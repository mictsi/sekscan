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

func TestDependenciesHTTP(t *testing.T) {
	db, c := filterFixture(t)
	h := historyHandler(db, c)
	const filters = "q=lodash&match=exact&ecosystem=npm&version=4.17.15&branch=main&page_size=2"
	w := filterFetch(h, "/api/dependencies?"+filters)
	var p dbstore.DependencyResult
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != 200 || p.Projects != 3 || p.MatchingProjects != 3 || p.Total != 3 || p.Versions != 1 || len(p.Items) != 2 || !p.HasNext {
		t.Fatalf("dependency API: %d %v %+v", w.Code, err, p)
	}
	for _, d := range p.Items {
		if !strings.HasSuffix(d.ScanID, "-run3") || d.Version != "4.17.15" || d.Location == nil || d.Location.Path != "package-lock.json" {
			t.Fatal("wrong scan or location", d)
		}
	}
	w = filterFetch(h, "/?tab=dependencies&"+filters)
	body := w.Body.String()
	for _, str := range []string{"Matching projects", "package-lock.json", "4.17.15", "/api/dependencies?", "component=", "#components", "Sekura &amp; Design/%_"} {
		if w.Code != 200 || !strings.Contains(body, str) {
			t.Fatalf("missing %q in dependency view (HTTP %d)", str, w.Code)
		}
	}
	next := regexp.MustCompile(`<a href="([^"]+)" rel="next"`).FindStringSubmatch(body)
	if len(next) != 2 {
		t.Fatal("missing next page")
	}
	u, err := url.Parse(html.UnescapeString(next[1]))
	if err != nil || u.Query().Get("page") != "2" || u.Query().Get("tab") != "dependencies" {
		t.Fatal("wrong next page", next)
	}
	want, _ := url.ParseQuery(filters)
	for key := range want {
		if u.Query().Get(key) != want.Get(key) {
			t.Fatal("dropped filter", key)
		}
	}
	projectLink := regexp.MustCompile(`<a class="strong" href="(/projects\?[^"]+)">`).FindStringSubmatch(body)
	if len(projectLink) != 2 {
		t.Fatal("missing project drill-down")
	}
	u, err = url.Parse(html.UnescapeString(projectLink[1]))
	if err != nil || u.Query().Get("project") != "Sekura & Design/%_" || u.Query().Get("tab") != "dependencies" {
		t.Fatal("wrong project scope", projectLink)
	}
	for key := range want {
		if u.Query().Get(key) != want.Get(key) {
			t.Fatal("project drill-down dropped filter", key)
		}
	}
	for _, invalid := range []string{"status=passed", "to=2025-01-01", "match=glob", "version=a&version=b", "q=x&q=y", "project=a&project=b", "page_size=201"} {
		if w := filterFetch(h, "/api/dependencies?"+invalid); w.Code != 400 {
			t.Fatal("accepted invalid filter", invalid, w.Code)
		}
	}
}

func TestDependenciesProjectScope(t *testing.T) {
	db, c := filterFixture(t)
	h := historyHandler(db, c)
	w := filterFetch(h, "/projects?project=service-0&tab=runs&branch=main&status=failed&q=run2&base=first&head=second")
	link := regexp.MustCompile(`id="tab-dependencies"[^>]+href="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(link) != 2 {
		t.Fatal("missing project dependency tab", w.Code)
	}
	u, err := url.Parse(html.UnescapeString(link[1]))
	if err != nil || u.Query().Encode() != "branch=main&project=service-0&tab=dependencies" {
		t.Fatal("run filters leaked into dependency search", link)
	}
	w = filterFetch(h, u.String()+"&q=lodash&match=exact")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "service-0-run3") || !strings.Contains(w.Body.String(), "Search all projects") || strings.Contains(w.Body.String(), "service-1-run3") {
		t.Fatal("wrong project inventory", w.Code)
	}
	locked := historyHandlerForProject(db, c, "service-0")
	for _, path := range []string{"/?tab=dependencies&q=lodash", "/projects?tab=dependencies&q=lodash", "/api/dependencies?q=lodash"} {
		w := filterFetch(locked, path)
		if strings.HasPrefix(path, "/api/") {
			var p dbstore.DependencyResult
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Projects != 1 || p.MatchingProjects != 1 || p.Total != 1 {
				t.Fatal("locked totals", err, p)
			}
		}
		if w.Code != 200 || !strings.Contains(w.Body.String(), "service-0-run3") || strings.Contains(w.Body.String(), "service-1") || strings.Contains(w.Body.String(), "Search all projects") {
			t.Fatal("locked project not enforced", path, w.Code)
		}
	}
	for _, path := range []string{"/?tab=dependencies&project=service-1", "/api/dependencies?project=service-1"} {
		if w := filterFetch(locked, path); w.Code != 400 {
			t.Fatal("server allowed project override", path, w.Code)
		}
	}
}

func TestDependenciesCLI(t *testing.T) {
	if v := dependencyField("name\nline\x1b[31m"); v != `"name\nline\x1b[31m"` {
		t.Fatal("unescaped terminal output", v)
	}
	cleanRuntimeEnv(t)
	_, c := filterFixture(t)
	cfg := filepath.Join(filepath.Dir(c.Storage.Path), "sekscan.json")
	if err := store.JSON(cfg, c); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	args := []string{"history", "dependencies", "--config", cfg, "--q", "lodash", "--version", "4.17.15", "--ecosystem", "npm", "--match", "exact"}
	if code := Run(context.Background(), append(args, "--json"), &out, &errs); code != 0 {
		t.Fatal(code, errs.String())
	}
	var p dbstore.DependencyResult
	if err := json.Unmarshal(out.Bytes(), &p); err != nil || p.Total != 3 || p.MatchingProjects != 3 {
		t.Fatal(err, p)
	}
	out.Reset()
	if code := Run(context.Background(), append(args, "--project", "service-1"), &out, &errs); code != 0 || !strings.Contains(out.String(), "service-1-run3") || !strings.Contains(out.String(), "4.17.15") || strings.Contains(out.String(), "service-0") {
		t.Fatal(code, out.String(), errs.String())
	}
}
