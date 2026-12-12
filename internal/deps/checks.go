package deps

import (
	"os"
	"os/exec"
	"path/filepath"

	"sekscan/internal/config"
)

// InstalledChecks follows the same installation order as Manager.resolve.
// A broken managed installation remains selected: Inspect must report integrity
// or version errors instead of quietly reducing coverage.
func InstalledChecks(c config.Config) map[string]bool {
	installed := func(name string) bool {
		if !c.Portable && c.Tools[name].Path != "" {
			_, err := os.Stat(c.Tools[name].Path)
			return !os.IsNotExist(err)
		}
		_, err := os.Lstat(filepath.Join(c.Paths.Bin, name, "current.json"))
		if !os.IsNotExist(err) {
			return true
		}
		if c.Portable {
			return false
		}
		_, err = exec.LookPath(name)
		return err == nil
	}
	return map[string]bool{
		"sbomqs": installed("sbomqs"), "shellcheck": installed("shellcheck"),
		"osv_scanner": installed("osv-scanner"), "trivy_vulnerabilities": installed("trivy"),
	}
}
