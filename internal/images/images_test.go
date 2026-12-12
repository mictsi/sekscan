package images

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegistry(t *testing.T) {
	for ref, want := range map[string]string{
		"alpine:3.22": "docker.io", "org/demo_app:Build-1": "docker.io",
		"registry.example:5000/org/service:1.0": "registry.example:5000",
		"localhost/demo":                        "localhost", "ghcr.io/org/demo@sha256:" + strings.Repeat("a", 64): "ghcr.io",
		"[::1]:5000/app:latest": "[::1]:5000",
	} {
		got, err := Registry(ref)
		if err != nil || got != want {
			t.Errorf("%s returned %q, %v", ref, got, err)
		}
	}
	for _, ref := range []string{"", "--bad", "dir:/etc", "https://example.test/a", "user:secret@example.test/org/a", "user@example.test/a", "registry.example:66666/a", "reg.example:0/a", "example.org//x", "org/../x", "org/x?secret=123", "example.org/a#token", "org/x@sha256:abc", "a:b:c", "org/x ", "name\nsecret", "name:", "a/"} {
		if _, err := Registry(ref); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("bad reference accepted or disclosed: %v", err)
		}
	}
}

func TestRegistryCredentialScope(t *testing.T) {
	t.Setenv("SEKSCAN_REGISTRY_HOST", "private.example:5000")
	t.Setenv("SEKSCAN_REGISTRY_USERNAME", "test-user")
	t.Setenv("SEKSCAN_REGISTRY_PASSWORD", "test-secret")
	t.Setenv("SEKSCAN_REGISTRY_TOKEN", "")
	t.Setenv("SEKSCAN_REGISTRY_AUTH", "auto")
	t.Setenv("DOCKER_CONFIG", "/unrelated")
	t.Setenv("REGISTRY_AUTH_FILE", "/unrelated")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret")
	ref := "private.example:5000/demo"
	check := func(target, mode, want string) {
		t.Helper()
		dir := t.TempDir()
		env, err := RegistryEnv(dir, target, mode)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range env {
			if strings.Contains(e, "test-secret") || strings.Contains(e, "test-user") || strings.Contains(e, "/unrelated") {
				t.Fatal("leaked credential or inherited login path")
			}
		}
		path := filepath.Join(dir, ".docker", "config.json")
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm()&0077 != 0 {
			t.Fatal("registry config permissions", err)
		}
		b, err := os.ReadFile(path)
		var cfg struct {
			Auths map[string]struct{ Auth string }
		}
		if err != nil || json.Unmarshal(b, &cfg) != nil {
			t.Fatal("bad temporary config", err)
		}
		if want == "" {
			if len(cfg.Auths) != 0 {
				t.Fatal("expected anonymous access")
			}
			return
		}
		if len(cfg.Auths) != 1 || cfg.Auths[want].Auth != base64.StdEncoding.EncodeToString([]byte("test-user:test-secret")) {
			t.Fatal("missing registry credential")
		}
	}
	check(ref, "", "private.example:5000")
	check(ref, "anonymous", "")
	check("private.example/demo", "auto", "")
	check("private.example:5001/demo", "auto", "")
	check("another.example/demo", "auto", "")
	if _, err := RegistryEnv(t.TempDir(), "other.example/demo", "env"); err == nil {
		t.Fatal("unscoped env credentials accepted")
	}
	t.Setenv("SEKSCAN_REGISTRY_HOST", "docker.io")
	t.Setenv("SEKSCAN_REGISTRY_TOKEN", "test-secret")
	if _, err := RegistryEnv(t.TempDir(), "alpine", "env"); err == nil {
		t.Fatal("accepted both token and password")
	}
	t.Setenv("SEKSCAN_REGISTRY_PASSWORD", "")
	check("alpine", "env", "https://index.docker.io/v1/")
	t.Setenv("SEKSCAN_REGISTRY_HOST", "")
	if _, err := RegistryEnv(t.TempDir(), "alpine", "auto"); err == nil {
		t.Fatal("missing authority accepted")
	}
	env, err := RegistryEnv(t.TempDir(), ref, "docker")
	if err != nil || !strings.Contains(strings.Join(env, "\n"), "DOCKER_CONFIG=/unrelated") {
		t.Fatal("docker credentials not selected", err)
	}
}

func TestDockerReference(t *testing.T) {
	for arg, want := range map[string]string{"app": "app:latest", "localhost:5000/org/name": "localhost:5000/org/name:latest", "abc012345678": "abc012345678", "org/web:v1": "org/web:v1"} {
		if got := DockerReference(arg); got != want {
			t.Fatal(arg, got)
		}
	}
}
