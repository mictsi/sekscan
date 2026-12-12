package dbstore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"sekscan/internal/model"
)

type LicenseFilter struct {
	Filter
	Issue string
}

type LicenseIssue struct {
	Project     string                  `json:"project"`
	ScanID      string                  `json:"scan_id"`
	StartedAt   string                  `json:"started_at"`
	Branch      string                  `json:"branch"`
	Revision    string                  `json:"revision"`
	Status      string                  `json:"status"`
	ComponentID string                  `json:"component_id,omitempty"`
	Name        string                  `json:"name"`
	Version     string                  `json:"version"`
	Ecosystem   string                  `json:"ecosystem"`
	PURL        string                  `json:"purl,omitempty"`
	RuleID      string                  `json:"rule_id"`
	Decision    string                  `json:"decision"`
	Reason      string                  `json:"reason"`
	Exception   string                  `json:"exception,omitempty"`
	Locations   []model.Location        `json:"locations"`
	Evidence    []model.LicenseEvidence `json:"evidence"`
}

type LicenseCoverage struct {
	Project     string `json:"project"`
	ScanID      string `json:"scan_id"`
	Incomplete  bool   `json:"incomplete"`
	Unevaluated bool   `json:"unevaluated"`
	Stale       bool   `json:"stale"`
}

type LicenseResult struct {
	Page[LicenseIssue]
	Projects         int               `json:"projects_scanned"`
	MatchingProjects int               `json:"matching_projects"`
	Violations       int               `json:"policy_violations"`
	Conflicts        int               `json:"evidence_conflicts"`
	Ambiguous        int               `json:"ambiguous_evidence"`
	OtherReviews     int               `json:"other_reviews_in_scope"`
	Incomplete       int               `json:"incomplete_projects"`
	Unevaluated      int               `json:"unevaluated_projects"`
	Stale            int               `json:"stale_projects"`
	ReviewScans      []LicenseCoverage `json:"review_scans,omitempty"`
}

func (i LicenseIssue) matches(q string) bool {
	if q == "" {
		return true
	}
	for _, value := range []string{i.Name, i.Version, i.Ecosystem, i.PURL, i.Project, i.RuleID} {
		if strings.Contains(strings.ToLower(value), q) {
			return true
		}
	}
	for _, e := range i.Evidence {
		if strings.Contains(strings.ToLower(e.Expression), q) {
			return true
		}
	}
	return false
}

// A recorded component decision distinguishes a checked project with no
// conflicts from inventory-only history, even when both scans passed.
func (s *Store) licenseDecisionSQL() string {
	switch s.dialect {
	case "postgres":
		return "(app.component_json::jsonb ->> 'license_decision')"
	case "mssql":
		return "JSON_VALUE(app.component_json, '$.license_decision')"
	default:
		return "json_extract(app.component_json, '$.license_decision')"
	}
}

// LicenseConflicts uses final, unresolved findings. A component's original
// decision can have been superseded by an exception or an only-new policy.
// Keep the evidence classification independent of that final decision.
func (s *Store) LicenseConflicts(ctx context.Context, filter LicenseFilter) (LicenseResult, error) {
	var result LicenseResult
	f, err := validateFilter(filter.Filter)
	if err != nil {
		return result, err
	}
	if f.Status != "" || f.From != "" || f.To != "" {
		return result, fmt.Errorf("licenses use the latest scan per project and do not accept status or date filters")
	}
	const active = "f.category='license' AND f.resolved=0 AND f.scope<>'operating-system'"
	const evidence = "f.rule_id IN ('license-evidence-conflict','license-evidence-ambiguous')"
	const other = "f.decision='review' AND NOT (" + evidence + ")"
	var predicate string
	switch filter.Issue {
	case "", "all":
		predicate = "(f.decision='fail' OR " + evidence + ")"
	case "policy":
		predicate = "f.decision='fail'"
	case "conflict":
		predicate = "f.rule_id='license-evidence-conflict'"
	case "ambiguous":
		predicate = "f.rule_id='license-evidence-ambiguous'"
	case "review":
		predicate = other
	default:
		return result, fmt.Errorf("issue must be all, policy, conflict, ambiguous or review")
	}
	ctx, cancel := s.bounded(ctx)
	defer cancel()
	cte, args := latestScanScope(f)
	// Stream only candidate findings and their attached evidence. The left
	// join keeps coverage for projects with zero matches in the same snapshot.
	q := cte + `, review_counts AS (
 SELECT f.scan_id,COUNT(*) AS total FROM latest l JOIN sekscan_findings f ON f.scan_id=l.id
 WHERE ` + active + ` AND ` + other + ` GROUP BY f.scan_id)
 SELECT l.project_key,l.id,l.started_at,l.branch,l.revision,l.status,
 CASE WHEN EXISTS (SELECT 1 FROM sekscan_components app WHERE app.scan_id=l.id
 AND app.scope='application' AND ` + s.licenseDecisionSQL() + ` IN ('pass','review','fail')) THEN 1 ELSE 0 END,
 COALESCE(rc.total,0),f.finding_json,c.component_json
 FROM latest l LEFT JOIN review_counts rc ON rc.scan_id=l.id
 LEFT JOIN sekscan_findings f ON f.scan_id=l.id AND ` + active + ` AND ` + predicate + `
 LEFT JOIN sekscan_components c ON c.scan_id=f.scan_id AND c.component_id=f.component_id
 ORDER BY l.project_key,l.id,CASE WHEN f.decision='fail' THEN 0 ELSE 1 END,c.name,f.ordinal`
	rows, err := s.db.QueryContext(ctx, s.bind(q), args...)
	if err != nil {
		return result, dbError("list license conflicts")
	}
	defer rows.Close()
	query := strings.ToLower(f.Query)
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(stamp)
	var lastScan, lastMatch string
	var items []LicenseIssue
	total := 0
	for rows.Next() {
		var i LicenseIssue
		var assessed, otherReviews int
		var rawFinding, rawComponent []byte
		if err := rows.Scan(&i.Project, &i.ScanID, &i.StartedAt, &i.Branch, &i.Revision, &i.Status, &assessed, &otherReviews, &rawFinding, &rawComponent); err != nil {
			return result, dbError("read license conflicts")
		}
		if i.ScanID != lastScan {
			lastScan = i.ScanID
			result.Projects++
			result.OtherReviews += otherReviews
			coverage := LicenseCoverage{Project: i.Project, ScanID: i.ScanID, Incomplete: i.Status == "incomplete", Unevaluated: assessed == 0, Stale: i.StartedAt < cutoff}
			if coverage.Incomplete {
				result.Incomplete++
			}
			if coverage.Unevaluated {
				result.Unevaluated++
			}
			if coverage.Stale {
				result.Stale++
			}
			if (coverage.Incomplete || coverage.Unevaluated || coverage.Stale) && len(result.ReviewScans) < 10 {
				result.ReviewScans = append(result.ReviewScans, coverage)
			}
		}
		if rawFinding == nil {
			continue
		}
		var finding model.Finding
		var component model.Component
		if json.Unmarshal(rawFinding, &finding) != nil || (rawComponent != nil && json.Unmarshal(rawComponent, &component) != nil) {
			return result, fmt.Errorf("invalid stored license evidence")
		}
		i.RuleID, i.Decision, i.Reason, i.Exception = finding.RuleID, finding.Decision, finding.DecisionReason, finding.Exception
		i.ComponentID, i.Name, i.Version, i.Ecosystem = component.ID, finding.Package, finding.Version, finding.Ecosystem
		i.PURL, i.Locations, i.Evidence = component.PURL, finding.Locations, component.Licenses
		if component.ID != "" {
			i.Name, i.Version, i.Ecosystem, i.Locations = component.Name, component.Version, component.Ecosystem, component.Locations
		}
		if !i.matches(query) {
			continue
		}
		if i.ScanID != lastMatch {
			result.MatchingProjects++
			lastMatch = i.ScanID
		}
		if i.Decision == "fail" {
			result.Violations++
		}
		if i.RuleID == "license-evidence-conflict" {
			result.Conflicts++
		}
		if i.RuleID == "license-evidence-ambiguous" {
			result.Ambiguous++
		}
		if total >= f.Offset && len(items) < f.Limit {
			items = append(items, i)
		}
		total++
	}
	if err := rows.Err(); err != nil {
		return result, dbError("finish license conflicts")
	}
	result.Page = NewPage(items, total, f.Limit, f.Offset)
	return result, nil
}
