package dbstore

import (
	"context"
	"strings"
	"testing"
	"time"

	"sekscan/internal/model"
)

func TestLatestDependencies(t *testing.T) {
	s := sqliteStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	pkg := func(id, version string) model.Component {
		return model.Component{ID: id, Name: "demo_%", Ecosystem: "npm", Version: version,
			PURL: "pkg:npm/owner/demo_%@" + version, Scope: "application",
			Locations: []model.Location{{Path: "package-lock.json", Line: 42}, {Path: "src/package.json"}}}
	}
	save := func(ns, key, id, branch, kind, status string, days int, components ...model.Component) {
		t.Helper()
		p, r := fixture(t)
		p.Namespace, p.Key = ns, key
		r.Namespace, r.ProjectKey, r.ID, r.Branch, r.Target.Kind = ns, key, id, branch, kind
		r.StartedAt = now.AddDate(0, 0, -days)
		r.FinishedAt = r.StartedAt.Add(time.Second)
		r.Status, r.Complete = status, status != "incomplete"
		r.ExitCode = map[string]int{"passed": 0, "failed": 1, "incomplete": 2}[status]
		r.Components = components
		r.Summary.Components = len(components)
		if err := s.Save(ctx, p, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	save("ns", "alpha", "a1", "main", "dir", "passed", 1, pkg("x", "old"))
	save("ns", "alpha", "a2", "main", "dir", "failed", 1, pkg("x", "1"), pkg("y", "2"))
	save("ns", "beta", "b1", "main", "dir", "passed", 9, pkg("x", "old"))
	save("ns", "beta", "b2", "dev", "image", "incomplete", 8)
	save("ns", "gamma", "c", "main", "dir", "incomplete", 1, pkg("x", "2"), pkg("other", ""))
	save("other", "delta", "d", "main", "dir", "passed", 1, pkg("private", "3"))
	save("ns", "epsilon", "e", "main", "dir", "passed", 1,
		model.Component{ID: "z", Name: "demo_%", Ecosystem: "license-file"},
		model.Component{ID: "a", Name: "demo-ab", Ecosystem: "npm", Version: "4"})
	search := func(f DependencyFilter) DependencyResult {
		t.Helper()
		f.Namespace = "ns"
		r, err := s.Dependencies(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	f := DependencyFilter{Filter: Filter{Query: "DEMO_%", Limit: 1}}
	r := search(f)
	if r.Projects != 4 || r.MatchingProjects != 2 || r.Total != 4 || r.Incomplete != 2 || r.Stale != 1 || r.Versions != 2 || r.UnknownVersions != 1 || len(r.Items) != 1 || !r.HasNext {
		t.Fatalf("wrong scope, coverage, or pagination: %+v", r)
	}
	first := r.Items[0]
	if first.ScanID != "a2" || first.Version != "1" || first.Status != "failed" || first.Location == nil || first.Location.Line != 42 || first.Locations != 2 {
		t.Fatal(first)
	}
	if len(r.TopVersions) != 2 || r.TopVersions[0].Version != "2" || r.TopVersions[0].Projects != 2 {
		t.Fatal(r.TopVersions)
	}
	f.Offset = 1
	if r = search(f); r.Items[0].Version != "2" || r.Items[0].Project != "alpha" {
		t.Fatal(r)
	}
	f.Offset = 0
	f.Version = "old"
	if r = search(f); r.Total != 0 || r.Projects != 4 || r.Incomplete != 2 {
		t.Fatalf("old version resurrected: %+v", r)
	}
	if len(r.ReviewScans) != 2 || r.ReviewScans[0].ScanID != "b2" || !r.ReviewScans[0].Stale || r.ReviewScans[1].ScanID != "c" {
		t.Fatal("missing coverage links for projects without a match", r.ReviewScans)
	}
	f.Branch = "main"
	if r = search(f); r.Total != 1 || r.Items[0].ScanID != "b1" || !r.Items[0].Stale {
		t.Fatal(r)
	}
	f.Branch, f.TargetKind = "", "dir"
	if r = search(f); r.Total != 1 || r.Items[0].ScanID != "b1" {
		t.Fatal(r)
	}
	f = DependencyFilter{Filter: Filter{Query: "owner/demo_%", Project: "gamma"}, Ecosystem: "NPM", Version: "2"}
	if r = search(f); r.Total != 1 || r.Items[0].Status != "incomplete" || r.Projects != 1 {
		t.Fatal(r)
	}
	f.Match = "exact"
	if r = search(f); r.Total != 0 {
		t.Fatal("substring accepted as exact", r)
	}
	f.Query = "pkg:npm/owner/demo_%@2"
	if r = search(f); r.Total != 1 {
		t.Fatal("exact PURL did not match", r)
	}
	f.Query = "demo_%"
	if r = search(f); r.Total != 1 {
		t.Fatal("exact name did not match", r)
	}
	f.Ecosystem = "python"
	if r = search(f); r.Total != 0 {
		t.Fatal("ecosystem ignored", r)
	}
	if r = search(DependencyFilter{}); r.Total != 5 {
		t.Fatal("included license records or stale evidence", r)
	}
}

func TestDependencyFilters(t *testing.T) {
	s := sqliteStore(t)
	for _, f := range []DependencyFilter{
		{Match: "regex"}, {Filter: Filter{Status: "passed"}}, {Filter: Filter{From: "2025-01-01"}},
		{Version: strings.Repeat("x", 257)}, {Ecosystem: strings.Repeat("x", 65)},
	} {
		f.Namespace = "testing"
		if _, err := s.Dependencies(context.Background(), f); err == nil {
			t.Fatal("invalid filter accepted", f)
		}
	}
}
