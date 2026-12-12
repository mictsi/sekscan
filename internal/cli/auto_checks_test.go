package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"sekscan/internal/config"
	"sekscan/internal/deps"
	"sekscan/internal/workspace"
)

func TestScannerSelectionFollowsInstallations(t *testing.T) {
	cleanRuntimeEnv(t)
	root := t.TempDir()
	if _, err := workspace.Init(root); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "sekscan.json")
	read := func() config.Config {
		t.Helper()
		rt, err := setupRuntime([]string{"config", "show", "--config", file, "--home", root})
		if err != nil {
			t.Fatal(err)
		}
		return rt.Config
	}
	verify := func(c config.Config, want bool) {
		t.Helper()
		v := c.Checks
		if v.SBOMQS != want || v.OSVScanner != want || v.TrivyVulnerabilities != want || v.ShellCheck != want {
			t.Fatalf("want auto=%v, got %+v", want, v)
		}
	}
	verify(read(), false)
	// An installation marker selects a tool even if integrity checks will fail.
	// No executable should be started just to load or display settings.
	for _, name := range []string{"trivy", "shellcheck", "sbomqs", "osv-scanner"} {
		dir := filepath.Join(root, "bin", name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "current.json"), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := read()
	verify(c, true)
	raw, err := json.Marshal(c.ForSave(root).FileSettings())
	if err != nil {
		t.Fatal(err)
	}
	var saved struct{ Checks map[string]bool }
	if err = json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	for key := range deps.InstalledChecks(c) {
		if _, ok := saved.Checks[key]; ok {
			t.Errorf("%s should still be automatic", key)
		}
	}
	if !saved.Checks["licenses"] {
		t.Fatal("lost unrelated checks")
	}
	for _, value := range []bool{false, true} {
		overrides := map[string]bool{}
		for key := range deps.InstalledChecks(c) {
			overrides[key] = value
		}
		b, _ := json.Marshal(map[string]any{"checks": overrides})
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
		c = read()
		c.ResolveChecks(map[string]bool{})
		verify(c, value)
		data, err := json.Marshal(c.ForSave(root).FileSettings())
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
		for key := range overrides {
			if v, ok := saved.Checks[key]; !ok || v != value {
				t.Error("lost override", key, value)
			}
		}
	}
}

func TestConfiguredToolsAndPortableDefaults(t *testing.T) {
	c := config.Default()
	c.ResolvePaths(t.TempDir())
	path := filepath.Join(c.WorkspaceRoot, "custom")
	if err := os.WriteFile(path, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	c.Tools["sbomqs"] = config.Tool{Path: path, Version: "latest"}
	t.Setenv("PATH", c.WorkspaceRoot)
	if err := os.WriteFile(filepath.Join(c.WorkspaceRoot, "shellcheck"), []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, portable := range []bool{true, false} {
		c.Portable = portable
		c.ResolveChecks(deps.InstalledChecks(c))
		if c.Checks.SBOMQS == portable || c.Checks.ShellCheck == portable || c.Checks.TrivyVulnerabilities || c.Checks.OSVScanner {
			t.Fatalf("portable=%v checks=%+v", portable, c.Checks)
		}
	}
}
