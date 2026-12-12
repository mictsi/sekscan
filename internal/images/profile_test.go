package images

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStableSelection(t *testing.T) {
	for _, tc := range []struct{ list, want string }{
		{"latest 1.10.3 v2.9.9 2.10.0 3.0.0-rc.1 3.0.0-alpine 20 2.11", "2.10.0"},
		{"v4.0.0 latest 4.0.0", "4.0.0"},
		{"v10.1.0 8.0.0", "v10.1.0"},
		{"1.4 012.3.4 2.1.3-rc latest", "latest"},
		{"2.0.0-beta 2.0.0.1 1.2.3/extra", ""},
		{"123456789012345678901234.0.0 99.0.0", "123456789012345678901234.0.0"},
	} {
		got, err := SelectTag(strings.Fields(tc.list))
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s => %q, %v", tc.list, got, err)
		}
	}
}

func TestProfileValidation(t *testing.T) {
	valid := Profile{Name: "internal", Host: "localhost:5000", Images: []string{"team/demo", "team/pin:v1", "other@sha256:" + strings.Repeat("a", 64)}}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Name = "bad name" },
		func(p *Profile) { p.Host = "https://foo.example" },
		func(p *Profile) { p.Host = "user:secret@foo.example" },
		func(p *Profile) { p.Images = nil },
		func(p *Profile) { p.Images = []string{"team/demo:1", "team/demo:2"} },
		func(p *Profile) { p.Images = []string{"team/demo@sha256:abc"} },
		func(p *Profile) { p.Images = []string{"team/demo:1@sha256:" + strings.Repeat("b", 64)} },
		func(p *Profile) { p.Images = []string{"../secret"} },
		func(p *Profile) { p.Auth = "env"; p.Credentials = "other!" },
		func(p *Profile) { p.Auth = "docker"; p.Credentials = "WORK" },
		func(p *Profile) { p.Prefix = "team" },
		func(p *Profile) { p.Strategy = "arbitrary" },
		func(p *Profile) { p.Platform = "--help" },
	} {
		bad := valid
		change(&bad)
		if err := bad.Validate(); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("invalid profile accepted or leaked: %v", err)
		}
	}
}

func TestGroupedCredentials(t *testing.T) {
	t.Setenv("SEKSCAN_REGISTRY_TOKEN", "unrelated")
	for _, key := range []string{"FIRST", "SECOND"} {
		t.Setenv("SEKSCAN_REGISTRY_"+key+"_HOST", "private.example:443")
		t.Setenv("SEKSCAN_REGISTRY_"+key+"_USERNAME", "reader")
		t.Setenv("SEKSCAN_REGISTRY_"+key+"_PASSWORD", "")
		t.Setenv("SEKSCAN_REGISTRY_"+key+"_TOKEN", "fixture-"+key)
	}
	for _, key := range []string{"FIRST", "SECOND"} {
		dir := t.TempDir()
		env, err := ProfileEnv(dir, "private.example:443/org/app:1", "env", key)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(env, " "), "fixture-") {
			t.Fatal("secret passed in process environment")
		}
		b, err := os.ReadFile(filepath.Join(dir, ".docker", "config.json"))
		if err != nil || !strings.Contains(string(b), base64.StdEncoding.EncodeToString([]byte("reader:fixture-"+key))) {
			t.Fatal("wrong credential group selected")
		}
		if _, err = ProfileEnv(t.TempDir(), "private.example/app", "env", key); err == nil {
			t.Fatal("sent credentials to a different authority")
		}
	}
}
