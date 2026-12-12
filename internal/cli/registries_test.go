package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sekscan/internal/config"
	"sekscan/internal/images"
	"sekscan/internal/server"
)

func TestRegistryPlanning(t *testing.T) {
	profiles := []images.Profile{
		{Name: "office", Host: "corp.example", Auth: "env", Credentials: "OFFICE", Platform: "linux/arm64", Discover: true, Prefix: "team", Images: []string{"team/pin:v3"}},
		{Name: "public", Host: "docker.io", Strategy: "latest", Images: []string{"library/alpine"}},
	}
	var calls []string
	list := func(ctx context.Context, p images.Profile, repo string) ([]string, error) {
		calls = append(calls, p.Name+"/"+repo)
		if repo == "" {
			return []string{"team/app", "team/pin", "teamish/other", "team/app"}, nil
		}
		return []string{"v1.0.0", "1.1.0", "latest", "2.0.0-rc"}, nil
	}
	jobs, err := registryJobs(t.Context(), profiles, registryRequest{InventoryOnly: true}, list)
	if err != nil || len(jobs) != 3 {
		t.Fatalf("jobs: %v, %v", jobs, err)
	}
	if strings.Join(calls, ",") != "office/,office/team/app" || jobs[0].Project != "office/team/app" || jobs[0].Image != "corp.example/team/app:1.1.0" || jobs[0].RegistryCredentials != "OFFICE" || jobs[0].Platform != "linux/arm64" || jobs[1].Image != "corp.example/team/pin:v3" || jobs[2].Image != "docker.io/library/alpine:latest" || jobs[2].RegistryAuth != "anonymous" || !*jobs[2].Settings.InventoryOnly {
		t.Fatalf("wrong plan: %+v, calls %v", jobs, calls)
	}
	b, _ := json.Marshal(jobs)
	if strings.Contains(string(b), "OFFICE") {
		t.Fatal("credential selection in plan")
	}
	calls = nil
	jobs, err = registryJobs(t.Context(), profiles, registryRequest{Name: "office", Image: "team/demo:4"}, list)
	if err != nil || len(jobs) != 1 || jobs[0].Image != "corp.example/team/demo:4" || len(calls) != 0 {
		t.Fatal("one explicit tag should bypass all discovery")
	}
	for _, req := range []registryRequest{{Name: "missing"}, {Image: "app"}, {Name: "office", Image: "bad@reference"}} {
		if _, err = registryJobs(t.Context(), profiles, req, list); err == nil {
			t.Fatalf("invalid request accepted: %+v", req)
		}
	}
}

func TestRegistryPlanPartialFailures(t *testing.T) {
	profiles := []images.Profile{{Name: "bad", Host: "registry.test", Discover: true, Images: []string{"repository", "explicit:v1"}}, {Name: "good", Host: "other.test", Images: []string{"app:latest"}}}
	jobs, err := registryJobs(t.Context(), profiles, registryRequest{}, func(context.Context, images.Profile, string) ([]string, error) {
		return nil, errors.New("access denied")
	})
	if err != nil || len(jobs) != 4 || jobs[0].PlanError == "" || jobs[1].PlanError != "" || jobs[2].PlanError == "" || jobs[3].Project != "good/app" {
		t.Fatal(jobs, err)
	}
	code, err := executeBatch(t.Context(), config.Default(), &common{}, jobs[:1], t.TempDir(), "GITHUB_TOKEN", true, true, io.Discard, io.Discard, func(b batchResult) {
		if b.FinishedAt != nil && (b.Incomplete != 1 || b.Items[0].ReportDir != "" || b.Items[0].Error != "access denied") {
			t.Error("wrong discovery failure summary")
		}
	})
	if code != 2 || err != nil {
		t.Fatalf("failed discovery: %d %v", code, err)
	}
}

func TestSettingsBoundaryAndSave(t *testing.T) {
	root := t.TempDir()
	sel := config.Selection{Root: root, File: filepath.Join(root, "test.json")}
	if err := os.WriteFile(sel.File, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := sel.ValidateDocument("{}")
	if err != nil {
		t.Fatal(err)
	}
	editor := newSettingsEditor(t.Context(), &appRuntime{Config: c, Selection: sel, FilePaths: c.Paths}, http.NotFoundHandler())
	defer editor.close()
	const host = "127.0.0.1:8080"
	const origin = "http://" + host
	secured := server.SecureHandler(host, editor)
	request := func(method, path, source, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Header.Set("Origin", source)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		secured.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d expected %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	page := request("GET", "/settings", "", "", 200)
	if strings.Contains(page, "Unlock") || strings.Contains(page, "key-file") || !strings.Contains(page, "/assets/settings.js") {
		t.Fatal("settings should load directly")
	}
	const api = "/api/settings"
	const load = `{"action":"load"}`
	request("POST", api, "", load, 403)
	request("POST", api, "http://other.example", load, 403)
	for _, invalid := range []string{"host", "content-type", "duplicate-origin"} {
		r := httptest.NewRequest("POST", origin+api, strings.NewReader(load))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		switch invalid {
		case "host":
			r.Host = "other.example"
		case "content-type":
			r.Header.Set("Content-Type", "text/plain")
		case "duplicate-origin":
			r.Header.Add("Origin", origin)
		}
		w := httptest.NewRecorder()
		secured.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("settings accepted invalid %s", invalid)
		}
	}
	request("POST", "/api/projects", origin, load, 405)
	request("POST", api, origin, `{"action":"load","path":"other"}`, 400)
	request("GET", api, origin, "", 404)
	var loaded struct{ Document config.Document }
	if err = json.Unmarshal([]byte(request("POST", api, origin, load, 200)), &loaded); err != nil {
		t.Fatal(err)
	}
	osvDir := filepath.Join(c.Paths.Bin, "osv-scanner")
	if err := os.MkdirAll(osvDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(osvDir, "current.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	invalid, _ := json.Marshal(settingsRequest{Action: "save", Revision: loaded.Document.Revision, Text: `{"osv_ecosystems":[]}`})
	if !strings.Contains(request("POST", api, origin, string(invalid), 400), "osv_ecosystems") {
		t.Fatal("automatic checks should participate in validation before saving")
	}
	body, _ := json.Marshal(settingsRequest{Action: "save", Revision: loaded.Document.Revision, Text: `{"registries":[{"name":"public","host":"docker.io","images":["library/alpine:3.22"]}]}`})
	if err = json.Unmarshal([]byte(request("POST", api, origin, string(body), 200)), &loaded); err != nil || loaded.Document.Backup == "" {
		t.Fatal("missing backup")
	}
	request("POST", api, origin, string(body), 409)
	request("POST", api, origin, `{"action":"scan","revision":"outdated"}`, 409)
	request("POST", api, origin, fmt.Sprintf(`{"action":"scan","revision":%q,"scan":{"plan":true}}`, loaded.Document.Revision), 200)
	editor.done.Wait()
	if !strings.Contains(request("POST", api, origin, `{"action":"status"}`, 200), "docker.io/library/alpine:3.22") {
		t.Fatal("preview ignored saved registry")
	}
}

func TestRegistryCatalogAllTags(t *testing.T) {
	var profiles []images.Profile
	if err := json.Unmarshal([]byte(`[{"name":"office","host":"registry.example","auth":"env","credentials":"OFFICE"}]`), &profiles); err != nil {
		t.Fatal(err)
	}
	list := func(ctx context.Context, p images.Profile, repo string) ([]string, error) {
		if repo == "" {
			return []string{"team/one", "team/two", "team/one"}, nil
		}
		return []string{"latest", "2.4", "2.4", "RC", "rc"}, nil
	}
	jobs, err := registryJobs(t.Context(), profiles, registryRequest{AllTags: true}, list)
	if err != nil || len(jobs) != 8 {
		t.Fatal(jobs, err)
	}
	seen := map[string]bool{}
	for _, j := range jobs {
		key := strings.ToLower(j.Project)
		if seen[key] || j.RegistryCredentials != "OFFICE" || j.RegistryAuth != "env" || j.PlanError != "" {
			t.Fatalf("invalid or duplicate job %+v", j)
		}
		seen[key] = true
	}
	profiles[0].Strategy = "all"
	profiles[0].Images = []string{"team/one:v1"}
	jobs, err = registryJobs(t.Context(), profiles, registryRequest{}, list)
	if err != nil || len(jobs) != 5 || jobs[0].Image != "registry.example/team/one:v1" || jobs[4].Image != "registry.example/team/two:rc" {
		t.Fatal(jobs, err)
	}
	jobs, err = registryJobs(t.Context(), profiles, registryRequest{Name: "office", Image: "team/one"}, func(ctx context.Context, p images.Profile, repo string) ([]string, error) {
		if repo != "team/one" {
			t.Fatalf("unexpected discovery for %q", repo)
		}
		tags := make([]string, 1182)
		for i := range tags {
			tags[i] = fmt.Sprintf("build-%04d", i)
		}
		return tags, nil
	})
	if err != nil || len(jobs) != 1182 || jobs[1181].Image != "registry.example/team/one:build-1181" {
		t.Fatalf("large tag listing: %d %v", len(jobs), err)
	}
}

func TestRegistryHubNamespace(t *testing.T) {
	var profiles []images.Profile
	if err := json.Unmarshal([]byte(`[{"name":"kthse","host":"https://hub.docker.com/u/kthse"}]`), &profiles); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"", "kth-nodejs-api"} {
		catalog := false
		jobs, err := registryJobs(t.Context(), profiles, registryRequest{Name: "kthse", Image: ref}, func(ctx context.Context, p images.Profile, repo string) ([]string, error) {
			if p.Host != "docker.io" || p.Prefix != "kthse" || p.Strategy != "newest" {
				t.Fatalf("invalid profile %+v", p)
			}
			if repo == "" {
				catalog = true
				return []string{"kthse/kth-nodejs-api"}, nil
			}
			if repo != "kthse/kth-nodejs-api" {
				t.Fatal(repo)
			}
			return []string{"2.4", "2.3", "latest"}, nil
		})
		if err != nil || len(jobs) != 1 || jobs[0].Project != "kthse/kth-nodejs-api" || jobs[0].Image != "docker.io/kthse/kth-nodejs-api:2.4" || catalog != (ref == "") {
			t.Fatal(jobs, err)
		}
	}
}
