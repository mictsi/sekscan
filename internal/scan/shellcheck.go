package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sekscan/internal/model"
)

// Check the first line of extensionless executables such as build wrappers.
// The caller has already checked file type, containment and exclusions.
func shellInterpreter(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return false, err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	if !strings.HasPrefix(line, "#!") {
		return false, nil
	}
	fields := strings.Fields(line[2:])
	if len(fields) > 0 && filepath.Base(fields[0]) == "env" {
		fields = fields[1:]
		if len(fields) > 0 && fields[0] == "-S" {
			fields = fields[1:]
		}
	}
	if len(fields) > 0 {
		switch filepath.Base(fields[0]) {
		case "sh", "bash", "ksh", "dash", "bats":
			return true, nil
		}
	}
	return false, nil
}

// Parse only rule metadata. Messages and suggested edits can contain secrets.
func ParseShellCheck(b []byte) ([]model.Finding, error) {
	var doc struct {
		Comments []struct {
			File, Level string
			Line, Code  int
		}
	}
	if json.Unmarshal(b, &doc) != nil || doc.Comments == nil {
		return nil, fmt.Errorf("invalid ShellCheck JSON1 report")
	}
	var findings []model.Finding
	levels := map[string]string{"error": "high", "warning": "medium", "info": "low", "style": "info"}
	incomplete := false
	for _, c := range doc.Comments {
		severity := levels[c.Level]
		if severity == "" || c.Code < 1000 || c.Code > 9999 || c.File == "" || c.Line < 1 {
			return findings, fmt.Errorf("invalid ShellCheck rule, severity or location")
		}
		code := "SC" + strconv.Itoa(c.Code)
		if c.Code == 1071 || c.Code == 1072 || c.Code == 1073 || c.Code == 1094 {
			incomplete = true
		}
		findings = append(findings, model.Finding{
			Category: "code", RuleID: "shellcheck:" + code, Title: "ShellCheck " + code,
			Scope: "application", Severity: severity, Locations: []model.Location{{Path: c.File, Line: c.Line}},
			Observations: []model.Observation{{Engine: "shellcheck", Severity: severity,
				SeveritySource: "ShellCheck level " + c.Level, URL: "https://www.shellcheck.net/wiki/" + code}},
		})
	}
	if incomplete {
		return findings, fmt.Errorf("ShellCheck could not parse the entire script")
	}
	return findings, nil
}
