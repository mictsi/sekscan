package config

import "fmt"

// OSVEcosystem maps package URL types to exact OSV bulk database directory
// names. Only these names can be used as download or cache path segments.
var osvNames = map[string]string{
	"golang": "Go", "maven": "Maven", "npm": "npm", "nuget": "NuGet",
	"composer": "Packagist", "pypi": "PyPI", "gem": "RubyGems", "cargo": "crates.io",
	"pub": "Pub", "hex": "Hex",
}

func OSVEcosystem(packageType string) string {
	return osvNames[packageType]
}

func ValidOSVEcosystem(name string) bool {
	for _, allowed := range osvNames {
		if name == allowed {
			return true
		}
	}
	return false
}

func (c Config) validateOSV() error {
	if c.Checks.OSVScanner && len(c.OSVEcosystems) == 0 {
		return fmt.Errorf("osv-scanner requires at least one entry in osv_ecosystems")
	}
	seen := map[string]bool{}
	for _, name := range c.OSVEcosystems {
		if !ValidOSVEcosystem(name) {
			return fmt.Errorf("unsupported OSV ecosystem %q", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate OSV ecosystem %q", name)
		}
		seen[name] = true
	}
	return nil
}
