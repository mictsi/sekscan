package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"sekscan/internal/config"
	"sekscan/internal/deps"
	"sekscan/internal/model"
	"sekscan/internal/policy"
	"sekscan/internal/runner"
)

type shellExecutor struct {
	t    *testing.T
	root string
}

func (x shellExecutor) Run(_ context.Context, q runner.Request) (runner.Result, error) {
	if reflect.DeepEqual(q.Args, []string{"--version"}) {
		return runner.Result{Stdout: []byte("version: 0.12.0")}, nil
	}
	input := filepath.Join(x.root, "one script.sh")
	if q.Dir == x.root || !reflect.DeepEqual(q.Args, []string{"--norc", "--format=json1", "--", input}) || !reflect.DeepEqual(q.SuccessCodes, []int{0, 1}) {
		x.t.Fatal(q.Args, q.Dir, q.SuccessCodes)
	}
	return runner.Result{ExitCode: 1, Stdout: []byte(fmt.Sprintf(`{"comments":[{"file":%q,"line":7,"level":"warning","code":2086,"message":"SECRET_SENTINEL","fix":{"replacement":"SECRET_SENTINEL"}}]}`, input))}, nil
}

func TestShellCheckInvocation(t *testing.T) {
	c := config.Default()
	c.Checks = config.Checks{ShellCheck: true}
	c.ResolvePaths(t.TempDir())
	root := t.TempDir()
	target := model.Target{Kind: "dir", Value: root}
	c.Exclude = append(c.Exclude, "ignored")
	for _, p := range []string{"ignored/test.sh", "node_modules/demo/foo.bash", "docs.md"} {
		writeInput(t, root, p)
	}
	ctx := context.Background()
	names, err := ToolsForTarget(ctx, c, target)
	if err != nil || !reflect.DeepEqual(names, []string{"syft"}) {
		t.Fatal(names, err)
	}
	writeInput(t, root, "one script.sh")
	names, err = ToolsForTarget(ctx, c, target)
	if err != nil || !reflect.DeepEqual(names, []string{"syft", "shellcheck"}) {
		t.Fatal(names, err)
	}
	m := deps.NewConfigured("", c)
	src := t.TempDir()
	if err = os.WriteFile(filepath.Join(src, "shellcheck"), []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = m.ImportBundle(ctx, "shellcheck", "0.12.0", src, "shellcheck", nil); err != nil {
		t.Fatal(err)
	}
	m.Executor = shellExecutor{t, root}
	s := Scanner{Config: c, Deps: m, Executor: m.Executor, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	report := &model.Report{}
	s.runExtension(ctx, report, Options{Target: target, Offline: true}, t.TempDir(), "", c.EffectiveExtensions()[0], nil, time.Second, 1<<20)
	b, _ := json.Marshal(report)
	if len(report.Findings) != 1 || report.Engines[0].Status != "completed" || report.Findings[0].RuleID != "shellcheck:SC2086" || report.Findings[0].Severity != "medium" || strings.Contains(string(b), "SECRET_SENTINEL") {
		t.Fatal(string(b))
	}
	for name, shebang := range map[string]string{"build": "#!/usr/bin/env -S bash -e", "wrapper": "#!/bin/sh", "helper": "#!/usr/bin/env python3"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(shebang+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	selected, err := selectInputs(ctx, target, "shell-scripts", c.Exclude)
	if err != nil || len(selected) != 3 {
		t.Fatal(selected, err)
	}
	if err = os.Symlink(filepath.Join(root, "one script.sh"), filepath.Join(root, "link.sh")); err == nil {
		if _, err = ToolsForTarget(ctx, c, target); err == nil {
			t.Fatal("symlink accepted")
		}
	}
	for _, bad := range []string{`{}`, `{"comments":null}`, `{"comments":[{}]}`, `{"comments":[{"file":"script","line":2,"level":"error","code":1072}]}`} {
		if _, err := ParseShellCheck([]byte(bad)); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestSBOMQuality(t *testing.T) {
	valid := `{"files":[{"spec":"cyclonedx","sbom_quality_score":0,"grade":"F","num_components":0,"comprehenssive":[{"category":"Identification","score":4.5}]}]}`
	q, err := ParseSBOMQS([]byte(valid))
	if err != nil || q.Score != 0 || q.Categories["Identification"] != 4.5 {
		t.Fatal(q, err)
	}
	for _, bad := range []string{`{}`, `{"files":[]}`, strings.Replace(valid, "score\":0", "score\":11", 1), strings.Replace(valid, "score\":0", "score\":null", 1)} {
		if _, err = ParseSBOMQS([]byte(bad)); err == nil {
			t.Fatal(bad)
		}
	}
	s := Scanner{Config: config.Default()}
	s.Config.Checks = config.Checks{SBOMQS: true, OSVScanner: true}
	r := &model.Report{}
	s.runSBOMChecks(r, t.TempDir(), t.TempDir(), NewInventory(), false, nil)
	r.Summarize(false)
	if r.Complete || len(r.Engines) != 2 || r.Engines[0].Status != "skipped" || !r.Engines[1].Required {
		t.Fatal(r.Engines)
	}
	r = &model.Report{}
	s.runSBOMChecks(r, t.TempDir(), t.TempDir(), NewInventory(), true, func(name string, checks, args []string, parse func([]byte, int) error, codes ...int) bool {
		if name != "sbomqs" || len(args) != 3 || args[0] != "score" || args[1] != "--json" || filepath.Base(args[2]) != "sbom.cdx.json" {
			t.Fatal(name, args)
		}
		if err := parse([]byte(valid), 0); err != nil {
			t.Fatal(err)
		}
		r.Engines = append(r.Engines, model.EngineRun{Name: name, Required: true, Status: "completed"})
		return true
	})
	r.Summarize(false)
	if !r.Complete || len(r.Findings) != 0 || r.Engines[0].SBOMQuality == nil || r.Engines[1].Required {
		t.Fatal(r)
	}
}

func TestOSVInventoryAndFindings(t *testing.T) {
	c := model.Component{ID: "first", Name: "example", Ecosystem: "npm", Version: "1.0", Scope: "application", PURL: "pkg:npm/example@1.0?arch=amd64", Locations: []model.Location{{Path: "app/package-lock.json"}}}
	other := c
	other.ID = "second"
	other.PURL = "pkg:npm/example@1.0?arch=arm64"
	path := filepath.Join(t.TempDir(), "input.cdx.json")
	in := []model.Component{c, other, {Name: "unselected", PURL: "pkg:pypi/other@1", Version: "1"}}
	index, needed, err := osvInput(path, in, []string{"npm"})
	if err != nil || len(index) != 1 || len(needed) != 1 || !needed["npm"] {
		t.Fatal(err, index, needed)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "unselected") || strings.Contains(string(b), "package-lock") || strings.Contains(string(b), "arch=") {
		t.Fatal(string(b))
	}
	data := `{
  "results": [
    {
      "packages": [
        {
          "package": {
            "name": "example",
            "version": "1.0",
            "ecosystem": "npm",
            "purl": "pkg:npm/example@1.0"
          },
          "groups": [
            {
              "ids": [
                "TEST-1"
              ],
              "max_severity": "8.1"
            }
          ],
          "vulnerabilities": [
            {
              "id": "TEST-1",
              "aliases": [
                "CVE-2099-0010"
              ],
              "details": "SECRET_SENTINEL",
              "affected": [
                {
                  "package": {
                    "name": "example",
                    "ecosystem": "npm"
                  },
                  "ranges": [
                    {
                      "type": "SEMVER",
                      "events": [
                        {
                          "fixed": "1.1"
                        }
                      ]
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    }
  ]
}`
	findings, err := parseOSV([]byte(data), index)
	if err != nil || len(findings) != 2 || findings[0].ComponentID != "first" || findings[1].ComponentID != "second" || findings[0].Severity != "high" || len(findings[0].FixedVersions) != 1 || findings[0].FixedVersions[0] != "1.1" {
		t.Fatal(err, findings)
	}
	f := findings[0]
	f.RuleID = "CVE-2099-0010"
	f.Observations = []model.Observation{{Engine: "grype"}}
	merged := policy.Deduplicate(append(findings, f), in)
	b, _ = json.Marshal(merged)
	if len(merged) != 2 || strings.Contains(string(b), "SECRET_SENTINEL") || !strings.Contains(string(b), "grype") || !strings.Contains(string(b), "osv-scanner") {
		t.Fatal(string(b))
	}
	for _, bad := range []string{`{}`, `{"results":[]}`, strings.Replace(data, "pkg:npm/example", "pkg:npm/unexpected", 1)} {
		if _, err := parseOSV([]byte(bad), index); err == nil {
			t.Fatal(bad)
		}
	}
	s := Scanner{Config: config.Default()}
	s.Config.Checks = config.Checks{OSVScanner: true}
	r := &model.Report{}
	s.runSBOMChecks(r, t.TempDir(), t.TempDir(), &Inventory{Components: in}, true, nil)
	r.Summarize(false)
	if r.Complete || !strings.Contains(r.Engines[0].Error, "npm (missing)") {
		t.Fatal(r.Engines)
	}
}
