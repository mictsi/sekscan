package config

// Keep the stored choices distinct from the effective booleans used by scans,
// config show and report hashes. An omitted choice follows the installation.
// The alias avoids calling Checks.UnmarshalJSON during the presence check.
type checkValues Checks
type fileChecks struct {
	checkValues
	SBOMQS               *bool `json:"sbomqs,omitempty"`
	ShellCheck           *bool `json:"shellcheck,omitempty"`
	OSVScanner           *bool `json:"osv_scanner,omitempty"`
	TrivyVulnerabilities *bool `json:"trivy_vulnerabilities,omitempty"`
}

// FileSettings preserves omitted checks when initializing, migrating or
// locking a config. Installing a tool later must not require another edit.
func (c Config) FileSettings() any {
	choices := c.choices
	choices.checkValues = checkValues(c.Checks)
	return struct {
		Config
		Checks fileChecks `json:"checks"`
	}{c, choices}
}

// ResolveChecks runs after resolving workspace paths and before applying
// per-job and CLI overrides. It never needs to start a scanner.
func (c *Config) ResolveChecks(installed map[string]bool) {
	if c.choices.SBOMQS == nil {
		c.Checks.SBOMQS = installed["sbomqs"]
	}
	if c.choices.ShellCheck == nil {
		c.Checks.ShellCheck = installed["shellcheck"]
	}
	if c.choices.OSVScanner == nil {
		c.Checks.OSVScanner = installed["osv_scanner"]
	}
	if c.choices.TrivyVulnerabilities == nil {
		c.Checks.TrivyVulnerabilities = installed["trivy_vulnerabilities"]
	}
}

func (c Config) AutomaticTrivy() bool { return c.choices.TrivyVulnerabilities == nil }
