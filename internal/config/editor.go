package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"sekscan/internal/model"
	"sekscan/internal/store"
)

var ErrChanged = errors.New("configuration changed on disk; reload before saving or running scans")

// Document keeps the original text so partial settings and relative paths
// survive editing. The editor never writes the resolved runtime config.
type Document struct {
	Path     string `json:"path"`
	Text     string `json:"text"`
	Revision string `json:"revision"`
	Backup   string `json:"backup,omitempty"`
}

func (s Selection) ReadDocument() (Document, error) {
	st, err := os.Lstat(s.File)
	if err != nil || !st.Mode().IsRegular() {
		return Document{}, fmt.Errorf("settings require a regular configuration file, without a symlink")
	}
	b, err := store.Read(s.File, 4<<20)
	if err != nil {
		return Document{}, fmt.Errorf("unable to read configuration (limit 4 MiB)")
	}
	text := string(b)
	return Document{Path: s.File, Text: text, Revision: model.Hash(text)}, nil
}

func (s Selection) ValidateDocument(text string) (Config, error) {
	c, err := Parse(s.File, []byte(text))
	if err != nil {
		return c, err
	}
	c.ResolvePaths(s.Root)
	return c, c.ValidatePortable()
}

// SaveDocument serializes editors sharing this directory. Validate the entire
// draft before making a private, byte-for-byte backup and replacing the file.
func (s Selection) SaveDocument(text, revision string) (Document, error) {
	if _, err := s.ValidateDocument(text); err != nil {
		return Document{}, err
	}
	dir := filepath.Join(filepath.Dir(s.File), ".sekscan-backups")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return Document{}, fmt.Errorf("cannot create backup directory")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return Document{}, fmt.Errorf("backup directory must be a private directory (0700)")
	}
	lock, err := os.Open(dir)
	if err != nil {
		return Document{}, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return Document{}, fmt.Errorf("backup directory busy or unavailable; try again")
	}
	current, err := s.ReadDocument()
	if err != nil {
		return Document{}, err
	}
	if revision != current.Revision {
		return Document{}, ErrChanged
	}
	if text == current.Text {
		return current, nil
	}
	f, err := os.CreateTemp(dir, filepath.Base(s.File)+"."+time.Now().UTC().Format("20060102T150405.000000000Z")+"-*.json")
	if err != nil {
		return Document{}, fmt.Errorf("could not create backup")
	}
	if _, err = f.WriteString(current.Text); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return Document{}, fmt.Errorf("could not complete backup")
	}
	if err = lock.Sync(); err != nil {
		return Document{}, fmt.Errorf("could not sync backup directory")
	}
	// Direct file edits need not participate in advisory locking.
	if latest, e := s.ReadDocument(); e != nil || latest.Revision != revision {
		return Document{}, ErrChanged
	}
	if err = store.Atomic(s.File, []byte(text), 0600); err != nil {
		return Document{}, fmt.Errorf("could not replace configuration; backup retained")
	}
	return Document{Path: s.File, Text: text, Revision: model.Hash(text), Backup: f.Name()}, nil
}
