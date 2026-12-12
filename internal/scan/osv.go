package scan

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"sekscan/internal/config"
	"sekscan/internal/model"
	"sekscan/internal/store"
)

// A PURL can represent more than one component in a multi-module application.
// Preserve all original locations without treating OSV as a second cataloger.
type osvIndex map[string][]model.Component

func osvInput(path string, components []model.Component, ecosystems []string) (osvIndex, map[string]bool, error) {
	enabled := map[string]bool{}
	for _, e := range ecosystems {
		enabled[e] = true
	}
	needed := map[string]bool{}
	index := osvIndex{}
	type component struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
	}
	var selected []component
	for _, c := range components {
		raw, ok := strings.CutPrefix(c.PURL, "pkg:")
		kind, _, slash := strings.Cut(raw, "/")
		eco := config.OSVEcosystem(kind)
		if !ok || !slash || !enabled[eco] || c.Version == "" || c.Name == "" {
			continue
		}
		// Qualifiers and subpaths distinguish installations, not advisory
		// coordinates. OSV may normalize or omit those fields in its output.
		id, _, _ := strings.Cut(c.PURL, "?")
		id, _, _ = strings.Cut(id, "#")
		at := strings.LastIndexByte(id, '@')
		if at < 0 || at == len(id)-1 {
			continue
		}
		if len(index[id]) == 0 {
			selected = append(selected, component{Type: "library", Name: c.Name, Version: c.Version, PURL: id})
		}
		index[id] = append(index[id], c)
		needed[eco] = true
	}
	if len(index) == 0 {
		return index, needed, nil
	}
	doc := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": selected}
	return index, needed, store.JSON(path, doc)
}

type osvPackage struct {
	Name, Version, Ecosystem, PURL string
}
type osvGroup struct {
	IDs         []string
	MaxSeverity string `json:"max_severity"`
}
type osvAdvisory struct {
	ID               string
	Aliases          []string
	DatabaseSpecific struct{ Severity string } `json:"database_specific"`
	Affected         []struct {
		Package osvPackage
		Ranges  []struct {
			Type   string
			Events []struct{ Fixed string }
		}
	}
}

func (a osvAdvisory) severity(groups []osvGroup) (string, string) {
	if value := model.NormalizeSeverity(a.DatabaseSpecific.Severity); value != "unknown" {
		return value, "OSV database severity"
	}
	for _, g := range groups {
		for _, id := range g.IDs {
			if id != a.ID {
				continue
			}
			v, err := strconv.ParseFloat(g.MaxSeverity, 64)
			if err != nil || !(v >= 0 && v <= 10) {
				continue
			}
			label := "OSV group maximum CVSS"
			switch {
			case v >= 9:
				return "critical", label
			case v >= 7:
				return "high", label
			case v >= 4:
				return "medium", label
			case v > 0:
				return "low", label
			default:
				return "info", label
			}
		}
	}
	return "unknown", "No OSV severity supplied"
}

func (a osvAdvisory) fixes(p osvPackage) []string {
	var fixes []string
	for _, affected := range a.Affected {
		if affected.Package.Name != p.Name || affected.Package.Ecosystem != p.Ecosystem {
			continue
		}
		for _, r := range affected.Ranges {
			if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
				continue
			}
			for _, event := range r.Events {
				if event.Fixed != "" {
					fixes = append(fixes, event.Fixed)
				}
			}
		}
	}
	// Avoid claiming fixes from unrelated release lines.
	if unique := model.Unique(fixes); len(unique) == 1 {
		return unique
	}
	return nil
}

var advisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:+-]{0,255}$`)

func parseOSV(data []byte, index osvIndex) ([]model.Finding, error) {
	var doc struct {
		Results []struct {
			Packages []struct {
				Package         osvPackage
				Groups          []osvGroup
				Vulnerabilities []osvAdvisory
			}
		}
	}
	if json.Unmarshal(data, &doc) != nil || doc.Results == nil {
		return nil, fmt.Errorf("invalid OSV-Scanner JSON")
	}
	var findings []model.Finding
	seen := map[string]bool{}
	for _, result := range doc.Results {
		for _, row := range result.Packages {
			p := row.Package
			components := index[p.PURL]
			if len(components) == 0 || p.Name == "" || p.Ecosystem == "" || p.Version == "" {
				return findings, fmt.Errorf("OSV-Scanner returned an unrecognized package")
			}
			seen[p.PURL] = true
			if len(row.Groups) > 0 && len(row.Vulnerabilities) == 0 {
				return findings, fmt.Errorf("OSV-Scanner returned incomplete advisory data")
			}
			for _, a := range row.Vulnerabilities {
				if !advisoryID.MatchString(a.ID) {
					return findings, fmt.Errorf("invalid OSV advisory ID")
				}
				severity, source := a.severity(row.Groups)
				fixes := a.fixes(p)
				observation := model.Observation{Engine: "osv-scanner", Advisory: a.ID, Severity: severity, SeveritySource: source, FixedVersions: fixes, URL: "https://osv.dev/vulnerability/" + url.PathEscape(a.ID)}
				for _, c := range components {
					findings = append(findings, model.Finding{
						Category: "vulnerability", RuleID: a.ID, Aliases: a.Aliases, ComponentID: c.ID, Package: c.Name, Version: c.Version, Ecosystem: c.Ecosystem, Scope: c.Scope,
						Title: a.ID + " in " + c.Name, Severity: severity, FixedVersions: fixes, Locations: c.Locations, Observations: []model.Observation{observation},
					})
				}
			}
		}
	}
	if len(seen) != len(index) {
		return findings, fmt.Errorf("OSV-Scanner accounted for %d of %d selected package URLs", len(seen), len(index))
	}
	return findings, nil
}
