package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sekscan/internal/config"
	"sekscan/internal/deps"
	"sekscan/internal/runner"
)

func TestExplicitImageOptions(t *testing.T) {
	t.Setenv("SEKSCAN_IMAGE_PLATFORM", "linux/arm64/v8")
	for _, test := range []struct {
		input, source, platform, auth string
		offline, valid                bool
	}{
		{"docker:demo:test", "", "", "", true, true},
		{"image:demo:test", "docker", "linux/amd64", "", true, true},
		{"registry:ghcr.io/a/b", "", "", "anonymous", false, true},
		{"image:alpine", "registry", "", "docker", false, true},
		{"image:alpine", "", "", "", false, true},
		{"docker:demo", "registry", "", "", false, false},
		{"docker:demo", "", "", "env", false, false},
		{"registry:demo", "", "", "", true, false},
		{"image:demo", "", "", "", true, false},
		{"registry:demo", "", "linux/--no", "", false, false},
		{"registry:demo", "", "", "oops", false, false},
	} {
		target, err := ParseTarget(test.input)
		if err != nil || target.Kind != "image" || !HasTargetPrefix(test.input) {
			t.Fatal(test, err)
		}
		err = ResolveImageOptions(&target, test.source, test.platform, test.auth, test.offline)
		if (err == nil) != test.valid {
			t.Fatal(test, err)
		}
		if err == nil {
			c := config.Default()
			c.Checks = config.Checks{}
			names, err := ToolsForTarget(context.Background(), c, target)
			if err != nil || slices.Contains(names, "crane") != (target.ImageSource == "registry") {
				t.Fatal(test, err, names)
			}
			if target.ImageSource == "registry" && target.Platform != "linux/arm64/v8" {
				t.Fatal("missing default platform")
			}
		}
	}
	for _, ref := range []string{"registry:user:withheld@host/repo", "image:user:withheld@host/repo", "docker:--bad"} {
		if target, err := ParseTarget(ref); err == nil || target.Value != "" || strings.Contains(err.Error(), "withheld") {
			t.Fatal("invalid image reference accepted or disclosed")
		}
	}
}

type imageExecutor struct {
	t                 *testing.T
	archive, loginDir string
	fail              bool
	calls             []string
}

func (x *imageExecutor) Run(_ context.Context, q runner.Request) (runner.Result, error) {
	x.t.Helper()
	name := filepath.Base(q.Executable)
	if strings.Contains(strings.Join(append(slices.Clone(q.Args), q.Env...), " "), "temporary-secret") {
		x.t.Fatal("registry secret in command or environment")
	}
	if len(q.Args) == 1 && (q.Args[0] == "version" || q.Args[0] == "--version") {
		v := map[string]string{"crane": "0.22.1", "syft": "1.0.0", "trivy": "1.0.0"}[name]
		return runner.Result{Stdout: []byte(v)}, nil
	}
	x.calls = append(x.calls, name)
	last := q.Args[len(q.Args)-1]
	switch name {
	case "crane", "docker":
		if name == "crane" {
			x.archive, x.loginDir = last, q.Dir
			if q.Args[0] != "pull" || !slices.Contains(q.Args, "linux/arm64") || !slices.Contains(q.Args, "private.example/team/app:v1") {
				x.t.Fatal(q.Args)
			}
			if _, err := os.Stat(filepath.Join(q.Dir, ".docker", "config.json")); err != nil {
				x.t.Fatal(err)
			}
		} else {
			if !slices.Equal(q.Args[:3], []string{"image", "save", "--output"}) || last != "demo:local" {
				x.t.Fatal(q.Args)
			}
			x.archive = q.Args[3]
		}
		if x.fail {
			return runner.Result{Stderr: []byte("unauthorized temporary-secret")}, fmt.Errorf("temporary-secret")
		}
		return runner.Result{}, os.WriteFile(x.archive, []byte("test archive"), 0600)
	case "syft":
		if last != "docker-archive:"+x.archive {
			x.t.Fatal(q.Args)
		}
		if x.loginDir != "" {
			if _, err := os.Stat(x.loginDir); !os.IsNotExist(err) {
				x.t.Fatal("registry credentials survived into scan")
			}
		}
		for _, arg := range q.Args {
			if strings.HasPrefix(arg, "cyclonedx-json=") || strings.HasPrefix(arg, "spdx-json=") {
				_, p, _ := strings.Cut(arg, "=")
				if err := os.WriteFile(p, []byte("{}"), 0600); err != nil {
					x.t.Fatal(err)
				}
			}
		}
		return runner.Result{Stdout: []byte(`{"artifacts":[{"name":"demo","version":"1","type":"npm"}],"source":{"metadata":{"imageID":"sha256:fixture"}}}`)}, nil
	case "trivy":
		if q.Args[len(q.Args)-2] != "--input" || last != x.archive {
			x.t.Fatal("different Trivy source", q.Args)
		}
		return runner.Result{Stdout: []byte(`{"SchemaVersion":2,"Results":[]}`)}, nil
	default:
		x.t.Fatal("unexpected scanner", name)
	}
	return runner.Result{}, nil
}

func TestImageSnapshot(t *testing.T) {
	for _, source := range []string{"docker", "registry", "denied"} {
		t.Run(source, func(t *testing.T) {
			t.Setenv("SEKSCAN_REGISTRY_HOST", "private.example")
			t.Setenv("SEKSCAN_REGISTRY_USERNAME", "demo")
			t.Setenv("SEKSCAN_REGISTRY_TOKEN", "temporary-secret")
			t.Setenv("SEKSCAN_REGISTRY_PASSWORD", "")
			t.Setenv("SEKSCAN_REGISTRY_AUTH", "auto")
			t.Setenv("SEKSCAN_IMAGE_PLATFORM", "linux/arm64")
			c := config.Default()
			c.ResolvePaths(t.TempDir())
			c.Checks = config.Checks{Licenses: true}
			c.DiagnosticStderr = true
			m := deps.NewConfigured("", c)
			ctx := context.Background()
			x := &imageExecutor{t: t, fail: source == "denied"}
			m.Executor = x
			for name, version := range map[string]string{"crane": "0.22.1", "syft": "1.0.0", "trivy": "1.0.0"} {
				src := t.TempDir()
				if err := os.WriteFile(filepath.Join(src, name), []byte("test"), 0700); err != nil {
					t.Fatal(err)
				}
				if _, err := m.ImportBundle(ctx, name, version, src, name, nil); err != nil {
					t.Fatal(err)
				}
			}
			ref := "registry:private.example/team/app:v1"
			first := "crane"
			if source == "docker" {
				first = "docker"
				ref = "docker:demo:local"
				bin := t.TempDir()
				if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("test"), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin)
			}
			target, err := ParseTarget(ref)
			if err != nil {
				t.Fatal(err)
			}
			s := Scanner{Config: c, Deps: m, Executor: x, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
			report, err := s.Run(ctx, Options{Target: target, Output: t.TempDir(), Offline: source == "docker"})
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{x.archive, x.loginDir} {
				if path != "" {
					if _, err := os.Stat(path); !os.IsNotExist(err) {
						t.Fatal("temporary material retained")
					}
				}
			}
			data, _ := json.Marshal(report)
			if strings.Contains(string(data), "temporary-secret") || report.Target.Kind != "image" || report.Target.Value != target.Value {
				t.Fatal("incorrect or unsafe report")
			}
			if x.fail {
				if report.Complete || report.ExitCode != 2 || !slices.Equal(x.calls, []string{"crane"}) {
					t.Fatal(report.Engines, x.calls)
				}
			} else if !report.Complete || report.Target.Identity != "sha256:fixture" || !slices.Equal(x.calls, []string{first, "syft", "trivy"}) {
				t.Fatal(report.Engines, x.calls)
			}
		})
	}
}
