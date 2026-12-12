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
	editor, err := newSettingsEditor(t.Context(), &appRuntime{Config: c, Selection: sel, FilePaths: c.Paths}, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	defer editor.close()
	if st, err := os.Stat(editor.path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("settings key should be private")
	}
	const host = "127.0.0.1:8080"
	const origin = "http://" + host
	secured := server.SecureHandler(host, editor)
	request := func(method, path, key, source, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Header.Set("X-Sekscan-Key", key)
		r.Header.Set("Origin", source)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		secured.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d expected %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	page := request("GET", "/settings", "", "", "", 200)
	if strings.Contains(page, editor.key) || strings.Contains(page, sel.File) || !strings.Contains(page, editor.path) {
		t.Fatal("unlock page leaked settings or omitted key file")
	}
	const api = "/api/settings"
	const load = `{"action":"load"}`
	request("POST", api, "", origin, load, 403)
	request("POST", api, editor.key, "", load, 403)
	request("POST", api, editor.key, "http://other.example", load, 403)
	request("POST", "/api/projects", editor.key, origin, load, 405)
	request("POST", api, editor.key, origin, `{"action":"load","path":"other"}`, 400)
	request("GET", api, editor.key, origin, "", 404)
	var loaded struct{ Document config.Document }
	if err = json.Unmarshal([]byte(request("POST", api, editor.key, origin, load, 200)), &loaded); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(settingsRequest{Action: "save", Revision: loaded.Document.Revision, Text: `{"registries":[{"name":"public","host":"docker.io","images":["library/alpine:3.22"]}]}`})
	if err = json.Unmarshal([]byte(request("POST", api, editor.key, origin, string(body), 200)), &loaded); err != nil || loaded.Document.Backup == "" {
		t.Fatal("missing backup")
	}
	request("POST", api, editor.key, origin, string(body), 409)
	request("POST", api, editor.key, origin, `{"action":"scan","revision":"outdated"}`, 409)
	request("POST", api, editor.key, origin, fmt.Sprintf(`{"action":"scan","revision":%q,"scan":{"plan":true}}`, loaded.Document.Revision), 200)
	editor.done.Wait()
	if !strings.Contains(request("POST", api, editor.key, origin, `{"action":"status"}`, 200), "docker.io/library/alpine:3.22") {
		t.Fatal("preview ignored saved registry")
	}
}
