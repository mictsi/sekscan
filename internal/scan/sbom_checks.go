package scan

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"sekscan/internal/model"
	"sekscan/internal/scannerdb"
)

type toolRunner func(name string, checks, args []string, parse func([]byte, int) error, successCodes ...int) bool

// Only consume the inventory produced by this run, even if an old report
// directory contains valid-looking SBOMs.
func (s *Scanner) runSBOMChecks(r *model.Report, cache, temp string, in *Inventory, inventoryOK bool, run toolRunner) {
	blocked := func(name, check string) bool {
		if !inventoryOK {
			r.Engines = append(r.Engines, model.EngineRun{Name: name, Checks: []string{check}, Status: "skipped", Required: true, Error: "Blocked by Syft failure. No current inventory is available."})
		}
		return !inventoryOK
	}
	if s.Config.Checks.SBOMQS && !blocked("sbomqs", "sbom-quality") {
		var quality *model.SBOMQuality
		run("sbomqs", []string{"sbom-quality"}, []string{"score", "--json", filepath.Join(temp, "sbom.cdx.json")}, func(b []byte, _ int) error {
			var err error
			quality, err = ParseSBOMQS(b)
			return err
		})
		r.Engines[len(r.Engines)-1].SBOMQuality = quality
	}
	if !s.Config.Checks.OSVScanner || blocked("osv-scanner", "vulnerability") {
		return
	}
	c := s.Config
	c.Paths.Cache = cache
	er := model.EngineRun{Name: "osv-scanner", Checks: []string{"vulnerability"}, Required: true, Status: "failed"}
	input := filepath.Join(temp, "osv.cdx.json")
	index, needed, err := osvInput(input, in.Components, c.OSVEcosystems)
	if err != nil {
		er.Error = "Could not stage OSV inventory"
		r.Engines = append(r.Engines, er)
		return
	}
	if len(index) == 0 {
		er.Required, er.Status, er.Error = false, "skipped", "No versioned package URLs in the configured OSV ecosystems"
		r.Engines = append(r.Engines, er)
		return
	}
	r.Warnings = append(r.Warnings, fmt.Sprintf("OSV-Scanner selected %d distinct versioned package URLs from %d Syft components. Only configured ecosystems and available package coordinates are checked.", len(index), len(in.Components)))
	var statuses []scannerdb.Status
	var unavailable []string
	for _, name := range c.OSVEcosystems {
		if !needed[name] {
			continue
		}
		st := scannerdb.InspectOSV(c, name)
		statuses = append(statuses, st)
		if st.State != "ready" {
			unavailable = append(unavailable, name+" ("+st.State+")")
		}
	}
	er.Database, _ = json.Marshal(statuses)
	if len(unavailable) > 0 {
		er.Error = "OSV databases unavailable: " + strings.Join(unavailable, ", ") + ". Run sekscan db update with osv_scanner enabled."
		r.Engines = append(r.Engines, er)
		return
	}
	args := []string{"scan", "source", "--offline", "--no-resolve", "--all-packages", "--format=json", "--lockfile=" + input}
	run(er.Name, er.Checks, args, func(data []byte, code int) error {
		findings, err := parseOSV(data, index)
		r.Findings = append(r.Findings, findings...)
		if err == nil && (code == 1) != (len(findings) > 0) {
			return fmt.Errorf("OSV-Scanner findings disagree with exit code")
		}
		return err
	}, 0, 1)
	r.Engines[len(r.Engines)-1].Database = er.Database
}
