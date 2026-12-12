package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/url"

	"sekscan/internal/config"
	"sekscan/internal/dbstore"
)

func printLicenseConflicts(out io.Writer, p dbstore.LicenseResult) {
	fmt.Fprintf(out, "Latest scan per project · %d of %d projects matched · %d policy violations · %d evidence conflicts · %d ambiguous\n", p.MatchingProjects, p.Projects, p.Violations, p.Conflicts, p.Ambiguous)
	fmt.Fprintf(out, "Coverage · %d without application license decisions · %d incomplete · %d older than 7 days\n", p.Unevaluated, p.Incomplete, p.Stale)
	if p.OtherReviews > 0 {
		fmt.Fprintf(out, "Other license reviews in scope · %d (use --issue review)\n", p.OtherReviews)
	}
	for _, i := range p.Items {
		fmt.Fprintf(out, "%s  %s  %s  %s  %s  %s  %s\n", dependencyField(i.Project), dependencyField(i.Name), dependencyField(i.Version), dependencyField(i.Ecosystem), dependencyField(i.RuleID), dependencyField(i.Decision), dependencyField(i.ScanID))
		fmt.Fprintf(out, "  %s\n", dependencyField(i.Reason))
		for _, e := range i.Evidence {
			fmt.Fprintf(out, "  %s  %s  %s\n", dependencyField(e.Expression), dependencyField(e.Source), dependencyField(e.Kind))
		}
		if len(i.Locations) > 0 {
			fmt.Fprintf(out, "  %s\n", dependencyField(i.Locations[0].Path))
		}
	}
}

func writeLicenseConflicts(w http.ResponseWriter, r *http.Request, db *dbstore.Store, c config.Config, page historyPage, f dbstore.Filter) {
	q := r.URL.Query()
	for _, key := range []string{"q", "issue", "branch", "kind", "status", "from", "to"} {
		if len(q[key]) > 1 {
			historyError(w, r, c, "duplicate "+key+" filter", http.StatusBadRequest)
			return
		}
	}
	page.Issue = q.Get("issue")
	result, err := db.LicenseConflicts(r.Context(), dbstore.LicenseFilter{Filter: f, Issue: page.Issue})
	if err != nil {
		historyError(w, r, c, err.Error(), http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/api/licenses" {
		writeHistoryJSON(w, result)
		return
	}
	if page.Mode == "projects" {
		page.Title = "License conflicts"
	}
	page.Licenses = result
	page.Pager = navigation(r, result.Page)
	writeHistory(w, page)
}

func (p historyPage) LicenseAPI() string {
	q, _ := url.ParseQuery(p.RawQuery)
	q.Del("tab")
	return "/api/licenses?" + q.Encode()
}

func (p historyPage) LicenseScope(project string) string {
	q, _ := url.ParseQuery(p.RawQuery)
	q.Del("page")
	q.Del("offset")
	q.Del("project")
	if project == "" {
		return "/?" + q.Encode()
	}
	q.Set("project", project)
	return "/projects?" + q.Encode()
}

func licenseURL(i dbstore.LicenseIssue) string {
	q := url.Values{"project": {i.Project}}
	if i.ComponentID != "" {
		q.Set("component", i.ComponentID)
	}
	return "/scans/" + url.PathEscape(i.ScanID) + "?" + q.Encode() + "#licenses"
}

func (p historyPage) OtherLicenseReviews() string {
	q, _ := url.ParseQuery(p.RawQuery)
	q.Del("page")
	q.Del("offset")
	q.Del("q")
	q.Set("issue", "review")
	return p.URLPath + "?" + q.Encode()
}
