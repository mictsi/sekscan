package dbstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"sekscan/internal/model"
)

type DependencyFilter struct {
	Filter
	Match, Version, Ecosystem string
}

type Dependency struct {
	Project     string          `json:"project"`
	ScanID      string          `json:"scan_id"`
	StartedAt   string          `json:"started_at"`
	Branch      string          `json:"branch"`
	Revision    string          `json:"revision"`
	TargetKind  string          `json:"target_kind"`
	Status      string          `json:"status"`
	Stale       bool            `json:"stale"`
	ComponentID string          `json:"component_id"`
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Ecosystem   string          `json:"ecosystem"`
	PURL        string          `json:"purl,omitempty"`
	Scope       string          `json:"scope"`
	Location    *model.Location `json:"first_location,omitempty"`
	Locations   int             `json:"location_count"`
}

type DependencyVersion struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
	Version   string `json:"version"`
	Projects  int    `json:"projects"`
}

type DependencyScan struct {
	Project   string `json:"project"`
	ScanID    string `json:"scan_id"`
	StartedAt string `json:"started_at"`
	Status    string `json:"status"`
	Stale     bool   `json:"stale"`
}

type DependencyResult struct {
	Page[Dependency]
	Projects         int                 `json:"projects_scanned"`
	MatchingProjects int                 `json:"matching_projects"`
	Incomplete       int                 `json:"incomplete_projects"`
	Stale            int                 `json:"stale_projects"`
	Versions         int                 `json:"distinct_versions"`
	UnknownVersions  int                 `json:"unknown_version_rows"`
	TopVersions      []DependencyVersion `json:"top_versions,omitempty"`
	ReviewScans      []DependencyScan    `json:"review_scans,omitempty"`
}

// Rank the selected scans before filtering components or license findings. A removal or a failed
// acquisition must never make an older inventory stand in for the latest run.
func latestScanScope(scope Filter) (string, []any) {
	scope.Query = ""
	where, args := scanWhere(scope)
	q := `WITH ranked AS (
 SELECT s.project_id,p.project_key,s.id,s.started_at,s.branch,s.revision,s.target_kind,s.status,
 ROW_NUMBER() OVER (PARTITION BY s.project_id ORDER BY s.started_at DESC,s.id DESC) AS rn` + where + `),
 latest AS (SELECT * FROM ranked WHERE rn=1) `
	return q, args
}

func (s *Store) dependencyQuery(f DependencyFilter) (string, []any) {
	q, args := latestScanScope(f.Filter)
	version := "c.version"
	if s.dialect == "mssql" {
		// The database's default collation may fold case in opaque versions.
		version += " COLLATE Latin1_General_100_BIN2"
	}
	q += `, matches AS (
 SELECT l.project_id,l.id AS scan_id,c.component_id,c.name,` + version + ` AS version,c.ecosystem,c.purl,c.scope
 FROM latest l JOIN sekscan_components c ON l.id=c.scan_id
 WHERE c.ecosystem<>'license-file'`
	if f.Query != "" {
		if f.Match == "exact" {
			q += " AND (LOWER(c.name)=? OR LOWER(c.purl)=?)"
			v := strings.ToLower(f.Query)
			args = append(args, v, v)
		} else {
			q += " AND (LOWER(c.name) LIKE ? ESCAPE '~' OR LOWER(c.purl) LIKE ? ESCAPE '~')"
			v := searchTerm(f.Query)
			args = append(args, v, v)
		}
	}
	if f.Ecosystem != "" {
		q += " AND LOWER(c.ecosystem)=?"
		args = append(args, strings.ToLower(f.Ecosystem))
	}
	if f.Version != "" {
		q += " AND " + version + "=?"
		args = append(args, f.Version)
	}
	return q + ") ", args
}

// Include projects with no matching packages. List incomplete scans first,
// then the oldest remaining stale scans, with counts across the full scope.
func (s *Store) dependencyCoverage(ctx context.Context, tx *sql.Tx, f Filter, cutoff string, result *DependencyResult) error {
	cte, args := latestScanScope(f)
	q, values := s.paginated(cte+`SELECT project_key,id,started_at,status,
 COUNT(*) OVER (), COUNT(CASE WHEN status='incomplete' THEN 1 END) OVER (),
 COUNT(CASE WHEN started_at<? THEN 1 END) OVER ()
 FROM latest ORDER BY CASE WHEN status='incomplete' THEN 0 ELSE 1 END,started_at,project_key`,
		append(args, cutoff), 10, 0)
	rows, err := tx.QueryContext(ctx, q, values...)
	if err != nil {
		return dbError("summarize dependency coverage")
	}
	defer rows.Close()
	for rows.Next() {
		var scan DependencyScan
		if err := rows.Scan(&scan.Project, &scan.ScanID, &scan.StartedAt, &scan.Status,
			&result.Projects, &result.Incomplete, &result.Stale); err != nil {
			return dbError("read dependency coverage")
		}
		scan.Stale = scan.StartedAt < cutoff
		if scan.Stale || scan.Status == "incomplete" {
			result.ReviewScans = append(result.ReviewScans, scan)
		}
	}
	if err := rows.Err(); err != nil {
		return dbError("finish dependency coverage")
	}
	return nil
}

func (s *Store) Dependencies(ctx context.Context, f DependencyFilter) (DependencyResult, error) {
	var result DependencyResult
	var err error
	f.Filter, err = validateFilter(f.Filter)
	if err != nil {
		return result, err
	}
	if f.Status != "" || f.From != "" || f.To != "" {
		return result, fmt.Errorf("dependencies use the latest scan per project and do not accept status or date filters")
	}
	if f.Match != "" && f.Match != "contains" && f.Match != "exact" {
		return result, fmt.Errorf("match must be contains or exact")
	}
	if len(f.Version) > 256 || len(f.Ecosystem) > 64 {
		return result, fmt.Errorf("version is limited to 256 bytes and ecosystem to 64 bytes")
	}

	ctx, cancel := s.bounded(ctx)
	defer cancel()
	// Keep the coverage, counts and rows on one inventory as scans arrive.
	opts := sql.TxOptions{ReadOnly: true}
	switch s.dialect {
	case "postgres":
		opts.Isolation = sql.LevelRepeatableRead
	case "mssql":
		// The driver rejects ReadOnly and snapshot isolation is opt-in.
		opts = sql.TxOptions{Isolation: sql.LevelSerializable}
	}
	tx, err := s.db.BeginTx(ctx, &opts)
	if err != nil {
		return result, dbError("start dependency lookup")
	}
	defer tx.Rollback()
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(stamp)
	if err := s.dependencyCoverage(ctx, tx, f.Filter, cutoff, &result); err != nil {
		return result, err
	}
	cte, args := s.dependencyQuery(f)
	counts := cte + `SELECT COUNT(*) AS total,COUNT(DISTINCT project_id) AS matching_projects,
 COUNT(DISTINCT NULLIF(version,'')) AS versions,
 COUNT(CASE WHEN version='' THEN 1 END) AS unknown_versions FROM matches`
	var total int
	if err := tx.QueryRowContext(ctx, s.bind(counts), args...).Scan(
		&total, &result.MatchingProjects,
		&result.Versions, &result.UnknownVersions); err != nil {
		return result, dbError("summarize latest dependencies")
	}
	result.Page = NewPage[Dependency](nil, total, f.Limit, f.Offset)
	if total == 0 {
		return result, nil
	}
	if f.Query != "" && f.Version == "" && result.Versions > 1 {
		q, values := s.paginated(cte+`SELECT name,ecosystem,version,COUNT(DISTINCT project_id) AS projects
 FROM matches WHERE version<>'' GROUP BY name,ecosystem,version
 ORDER BY projects DESC,name,ecosystem,version`, args, 8, 0)
		rows, err := tx.QueryContext(ctx, q, values...)
		if err != nil {
			return result, dbError("group dependency versions")
		}
		defer rows.Close()
		for rows.Next() {
			var v DependencyVersion
			if err := rows.Scan(&v.Name, &v.Ecosystem, &v.Version, &v.Projects); err != nil {
				return result, dbError("read dependency versions")
			}
			result.TopVersions = append(result.TopVersions, v)
		}
		if err := rows.Err(); err != nil {
			return result, dbError("finish dependency versions")
		}
	}
	// Page the narrow keys before retrieving location evidence. Report blobs,
	// license evidence and the full inventory never enter the response.
	q, values := s.paginated(cte+`, selected AS (
 SELECT m.*,l.project_key,l.started_at,l.branch,l.revision,l.target_kind,l.status
 FROM matches m JOIN latest l ON l.id=m.scan_id
 ORDER BY m.name,m.ecosystem,l.project_key,m.version,m.component_id`, args, f.Limit, f.Offset)
	q += `) SELECT d.project_key,d.scan_id,d.started_at,d.branch,d.revision,d.target_kind,d.status,
 d.component_id,d.name,d.version,d.ecosystem,d.purl,d.scope,c.component_json
 FROM selected d JOIN sekscan_components c ON c.scan_id=d.scan_id AND c.component_id=d.component_id
 ORDER BY d.name,d.ecosystem,d.project_key,d.version,d.component_id`
	rows, err := tx.QueryContext(ctx, q, values...)
	if err != nil {
		return result, dbError("list latest dependencies")
	}
	defer rows.Close()
	var items []Dependency
	for rows.Next() {
		var d Dependency
		var raw []byte
		if err := rows.Scan(&d.Project, &d.ScanID, &d.StartedAt, &d.Branch, &d.Revision, &d.TargetKind,
			&d.Status, &d.ComponentID, &d.Name, &d.Version, &d.Ecosystem, &d.PURL, &d.Scope, &raw); err != nil {
			return result, dbError("read latest dependencies")
		}
		var evidence struct {
			Locations []model.Location `json:"locations"`
		}
		if err := json.Unmarshal(raw, &evidence); err != nil {
			return result, fmt.Errorf("invalid stored component")
		}
		d.Stale = d.StartedAt < cutoff
		d.Locations = len(evidence.Locations)
		if d.Locations > 0 {
			first := evidence.Locations[0]
			d.Location = &first
		}
		items = append(items, d)
	}
	if err := rows.Err(); err != nil {
		return result, dbError("finish latest dependencies")
	}
	result.Page = NewPage(items, total, f.Limit, f.Offset)
	return result, nil
}
