package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sekscan/internal/dbstore"
	"sekscan/internal/store"
)

func TestLicenseReportsHTTP(t *testing.T) {
	db, c := filterFixture(t)
	h := historyHandler(db, c)
	w := filterFetch(h, "/api/licenses?page_size=2")
	var result dbstore.LicenseResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 200 || result.Total != 6 || result.Violations != 3 || result.Conflicts != 3 || result.Projects != 3 || result.MatchingProjects != 3 || len(result.Items) != 2 || !result.HasNext {
		t.Fatalf("%v %d %+v", err, w.Code, result)
	}
	for _, row := range result.Items {
		if !strings.HasSuffix(row.ScanID, "-run3") || len(row.Evidence) == 0 || row.ComponentID == "" {
			t.Fatal(row)
		}
	}
	const filters = "issue=conflict&q=mit&branch=main&page_size=2"
	w = filterFetch(h, "/?tab=licenses&"+filters)
	body := w.Body.String()
	for _, value := range []string{"Evidence conflicts", "internal-widget", "GPL-3.0-only", "syft", "detected", "Sekura &amp; Design/%_", "component=", "#licenses", "/api/licenses?", "license-evidence-conflict"} {
		if w.Code != 200 || !strings.Contains(body, value) {
			t.Errorf("status %d missing %q", w.Code, value)
		}
	}
	if strings.Contains(body, "reporting-addon") {
		t.Error("wrong filter")
	}
	for _, pattern := range []string{`<a href="([^"]+)" rel="next"`, `<a class="strong" href="(/projects\?[^"]+)"`} {
		link := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if len(link) != 2 {
			t.Fatal("missing link", pattern)
		}
		u, err := url.Parse(html.UnescapeString(link[1]))
		if err != nil || u.Query().Get("tab") != "licenses" || u.Query().Get("issue") != "conflict" || u.Query().Get("q") != "mit" || u.Query().Get("branch") != "main" {
			t.Fatal("lost scope", link)
		}
		if u.Path == "/projects" && u.Query().Get("project") != "Sekura & Design/%_" {
			t.Fatal("wrong project", link)
		}
	}
	w = filterFetch(h, "/projects?project=service-0&tab=licenses&issue=policy")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "reporting-addon") || strings.Contains(w.Body.String(), "internal-widget") || !strings.Contains(w.Body.String(), "Search all projects") {
		t.Fatal("wrong project policy view", w.Code)
	}
	for _, bad := range []string{"issue=bad", "issue=policy&issue=conflict", "project=x&project=y", "q=x&q=y", "status=passed", "from=2025-01-01", "page_size=201"} {
		if w := filterFetch(h, "/api/licenses?"+bad); w.Code != 400 {
			t.Fatal("accepted", bad)
		}
	}
	locked := historyHandlerForProject(db, c, "service-0")
	for _, path := range []string{"/api/licenses", "/projects?tab=licenses", "/?tab=licenses"} {
		w = filterFetch(locked, path)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "service-0-run3") || strings.Contains(w.Body.String(), "service-1") || strings.Contains(w.Body.String(), "Search all projects") {
			t.Fatal("project filter", path, w.Code)
		}
	}
	if w := filterFetch(locked, "/api/licenses?project=service-1"); w.Code != 400 {
		t.Fatal("allowed project override")
	}
}

func TestLicensesCLI(t *testing.T) {
	cleanRuntimeEnv(t)
	_, c := filterFixture(t)
	cfg := filepath.Join(filepath.Dir(c.Storage.Path), "sekscan.json")
	if err := store.JSON(cfg, c); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	args := []string{"history", "licenses", "--config", cfg, "--project", "service-0", "--issue", "conflict", "--q", "mit"}
	if code := Run(context.Background(), args, &out, &errs); code != 0 || !strings.Contains(out.String(), "internal-widget") || !strings.Contains(out.String(), "GPL-3.0-only") || strings.Contains(out.String(), "reporting-addon") {
		t.Fatal(code, out.String(), errs.String())
	}
	out.Reset()
	var p dbstore.LicenseResult
	if code := Run(context.Background(), append(args, "--json"), &out, &errs); code != 0 || json.Unmarshal(out.Bytes(), &p) != nil || p.Total != 1 || p.Items[0].ScanID != "service-0-run3" {
		t.Fatal(code, out.String(), errs.String())
	}
}
