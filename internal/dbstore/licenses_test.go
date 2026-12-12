package dbstore

import (
	"context"
	"testing"
	"time"

	"sekscan/internal/model"
)

func TestLatestLicenseConflicts(t *testing.T) {
	db := sqliteStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	save := func(ns, key, id, branch string, age int, modify func(*model.Report)) {
		t.Helper()
		p, r := fixture(t)
		p.Namespace, p.Key = ns, key
		r.Namespace, r.ProjectKey, r.ID, r.Branch = ns, key, id, branch
		r.StartedAt = now.AddDate(0, 0, -age)
		r.FinishedAt = r.StartedAt.Add(time.Second)
		if modify != nil {
			modify(r)
		}
		if err := db.Save(ctx, p, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	save("ns", "alpha", "a1", "main", 1, nil)
	save("ns", "alpha", "a2", "main", 1, func(r *model.Report) {
		for j := range r.Findings {
			f := &r.Findings[j]
			switch f.RuleID {
			case "license-policy":
				f.Decision = "accepted"
				f.Exception = "waiver"
			case "license-evidence-conflict":
				f.Decision = "fail"
			}
		}
	})
	save("ns", "beta", "b1", "main", 5, nil)
	save("ns", "beta", "b2", "dev", 0, func(r *model.Report) {
		r.Resolved, r.Findings = r.Findings, nil
		for j := range r.Components {
			r.Components[j].LicenseDecision = ""
		}
		r.Complete, r.Status, r.ExitCode = false, "incomplete", 2
	})
	save("ns", "gamma", "c", "main", 9, func(r *model.Report) {
		for j := range r.Findings {
			f := &r.Findings[j]
			switch f.RuleID {
			case "license-policy":
				f.Decision = "pass"
			case "license-evidence-conflict":
				f.RuleID = "license-evidence-ambiguous"
				f.Decision = "accepted"
				f.Exception = "documented"
				f.DecisionReason = "verified by team"
			}
		}
	})
	save("ns", "delta", "d", "main", 0, func(r *model.Report) {
		r.Resolved, r.Findings = r.Findings, nil
		r.Status, r.ExitCode, r.Complete = "passed", 0, true
		for j := range r.Components {
			r.Components[j].LicenseDecision = ""
		}
	})
	save("other", "alpha", "e", "main", 0, nil)
	search := func(f LicenseFilter) LicenseResult {
		t.Helper()
		f.Namespace = "ns"
		res, err := db.LicenseConflicts(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	f := LicenseFilter{Filter: Filter{Limit: 1}}
	res := search(f)
	if res.Projects != 4 || res.MatchingProjects != 2 || res.Incomplete != 1 || res.Unevaluated != 2 || res.Stale != 1 || len(res.ReviewScans) != 3 || res.Total != 2 || res.OtherReviews != 2 || res.Violations != 1 || res.Conflicts != 1 || res.Ambiguous != 1 || !res.HasNext || len(res.Items) != 1 {
		t.Fatalf("incorrect totals: %+v", res)
	}
	first := res.Items[0]
	if first.ScanID != "a2" || first.Name != "internal-widget" || first.Version == "" || first.Decision != "fail" || len(first.Evidence) != 3 || len(first.Locations) == 0 {
		t.Fatal(first)
	}
	f.Offset = 1
	if res = search(f); len(res.Items) != 1 || res.Items[0].Exception != "documented" || res.Items[0].Reason != "verified by team" || res.HasNext {
		t.Fatal(res)
	}
	if res = search(LicenseFilter{Issue: "review"}); res.Total != 2 || res.Items[0].RuleID != "license-unknown" || res.Conflicts != 0 || res.Violations != 0 {
		t.Fatal(res)
	}
	for _, issue := range []string{"policy", "conflict", "ambiguous"} {
		res = search(LicenseFilter{Issue: issue})
		if res.Total != 1 || (res.Items[0].Project == "gamma") != (issue == "ambiguous") {
			t.Fatal(issue, res)
		}
	}
	if res = search(LicenseFilter{Filter: Filter{Query: "AGPL-3.0"}}); res.Total != 0 || res.Projects != 4 {
		t.Fatalf("resolved, excepted or outdated violations returned: %+v", res)
	}
	if res = search(LicenseFilter{Filter: Filter{Query: "agpl-3.0", Branch: "main", Project: "beta"}}); res.Total != 1 || res.Items[0].ScanID != "b1" || res.Items[0].RuleID != "license-policy" {
		t.Fatal(res)
	}
	if res = search(LicenseFilter{Filter: Filter{Query: "INTERNAL-WIDGET", Project: "delta"}}); res.Total != 0 || res.Unevaluated != 1 || res.Incomplete != 0 {
		t.Fatal(res)
	}
	for _, f := range []LicenseFilter{{Issue: "unknown"}, {Filter: Filter{Status: "passed"}}, {Filter: Filter{From: "2026-01-01"}}, {Filter: Filter{To: "2026-01-01"}}} {
		f.Namespace = "ns"
		if _, err := db.LicenseConflicts(ctx, f); err == nil {
			t.Fatal("accepted invalid license filter", f)
		}
	}
}
