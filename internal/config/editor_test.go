package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditDocument(t *testing.T) {
	root := t.TempDir()
	s := Selection{Root: root, File: filepath.Join(root, "settings.json")}
	before := "{\n  \"timeout\" : \"5m\"\n}\n"
	if err := os.WriteFile(s.File, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	old, err := s.ReadDocument()
	if err != nil {
		t.Fatal(err)
	}
	if doc, err := s.SaveDocument(before, old.Revision); err != nil || doc.Backup != "" {
		t.Fatalf("no-op: %v", err)
	}
	profile := `{"name":"test","host":"reg.example","images":["team/api"]}`
	for _, text := range []string{
		`{"timeout":"bad"}`, `{"paths":{"cache":"../escape"}}`,
		`{"registries":[` + profile + "," + profile + `]}`,
		`{"registries":[{"name":"bad","host":"reg.example","password":"unsafe"}]}`,
		strings.Repeat(" ", 4<<20) + "{}",
	} {
		if _, err = s.SaveDocument(text, old.Revision); err == nil {
			t.Fatal("invalid draft saved")
		}
	}
	after := `{"registries":[` + profile + `]}`
	doc, err := s.SaveDocument(after, old.Revision)
	if err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{s.File: after, doc.Backup: before} {
		b, err := os.ReadFile(file)
		if err != nil || string(b) != want {
			t.Fatalf("incorrect file %s: %v", file, err)
		}
		st, err := os.Stat(file)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("expected private file")
		}
	}
	if doc.Revision == old.Revision {
		t.Fatal("unchanged revision")
	}
	if err = os.WriteFile(s.File, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveDocument(before, doc.Revision); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale edit accepted: %v", err)
	}
	files, err := os.ReadDir(filepath.Dir(doc.Backup))
	if err != nil || len(files) != 1 {
		t.Fatal("unexpected backups")
	}
	if current, err := s.ReadDocument(); err != nil || current.Text != "{}" {
		t.Fatal("lost direct edit")
	}
}

func TestBackupFailureAndSymlink(t *testing.T) {
	root := t.TempDir()
	s := Selection{Root: root, File: filepath.Join(root, "app.json")}
	if err := os.WriteFile(s.File, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	old, err := s.ReadDocument()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(t.TempDir(), filepath.Join(root, ".sekscan-backups")); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveDocument(`{"timeout":"1m"}`, old.Revision); err == nil {
		t.Fatal("ignored unsafe backup directory")
	}
	if doc, err := s.ReadDocument(); err != nil || doc != old {
		t.Fatal("original file changed")
	}
	alias := filepath.Join(root, "alias.json")
	if err = os.Symlink(s.File, alias); err != nil {
		t.Fatal(err)
	}
	s.File = alias
	if _, err = s.ReadDocument(); err == nil {
		t.Fatal("followed config symlink")
	}
}
