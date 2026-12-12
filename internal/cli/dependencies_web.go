package cli

import (
	"net/http"
	"net/url"

	"sekscan/internal/config"
	"sekscan/internal/dbstore"
)

func writeDependencies(w http.ResponseWriter, r *http.Request, db *dbstore.Store, c config.Config, page historyPage, f dbstore.Filter) {
	q := r.URL.Query()
	for _, key := range []string{"q", "branch", "kind", "match", "version", "ecosystem", "status", "from", "to"} {
		if len(q[key]) > 1 {
			historyError(w, r, c, "duplicate "+key+" filter", http.StatusBadRequest)
			return
		}
	}
	page.Match, page.Version, page.Ecosystem = q.Get("match"), q.Get("version"), q.Get("ecosystem")
	result, err := db.Dependencies(r.Context(), dbstore.DependencyFilter{
		Filter: f, Match: page.Match, Version: page.Version, Ecosystem: page.Ecosystem,
	})
	if err != nil {
		historyError(w, r, c, err.Error(), http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/api/dependencies" {
		writeHistoryJSON(w, result)
		return
	}
	if page.Mode == "projects" {
		page.Title = "Dependencies"
	}
	page.Dependencies = result
	page.Pager = navigation(r, result.Page)
	writeHistory(w, page)
}

func (p historyPage) DependencyAPI() string {
	q, _ := url.ParseQuery(p.RawQuery)
	q.Del("tab")
	return "/api/dependencies?" + q.Encode()
}

func (p historyPage) ResetDependencies() string {
	q := url.Values{"tab": {"dependencies"}}
	if p.Mode == "runs" || p.LockedProject != "" {
		q.Set("project", p.Project)
	}
	return p.URLPath + "?" + q.Encode()
}

// Carry only the search and scan filters into a different result set.
func (p historyPage) dependencyFilters() url.Values {
	q, _ := url.ParseQuery(p.RawQuery)
	for key := range q {
		switch key {
		case "tab", "project", "branch", "kind", "page_size", "q", "ecosystem", "match", "version":
		default:
			q.Del(key)
		}
	}
	return q
}

func (p historyPage) AllDependencies() string {
	q := p.dependencyFilters()
	q.Del("project")
	return "/?" + q.Encode()
}

func (p historyPage) ProjectDependencies(project string) string {
	q := p.dependencyFilters()
	q.Set("project", project)
	return "/projects?" + q.Encode()
}

func (p historyPage) VersionLink(v dbstore.DependencyVersion) string {
	q := p.dependencyFilters()
	q.Set("q", v.Name)
	q.Set("match", "exact")
	q.Set("ecosystem", v.Ecosystem)
	q.Set("version", v.Version)
	return p.URLPath + "?" + q.Encode()
}
