package scannerdb

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"sekscan/internal/config"
	"sekscan/internal/deps"
	"sekscan/internal/store"
)

const maxOSVArchive = 512 << 20

type osvSnapshot struct {
	Ecosystem    string    `json:"ecosystem"`
	DownloadedAt time.Time `json:"downloaded_at"`
	SHA256       string    `json:"sha256"`
}

func osvDir(c config.Config, ecosystem string) (string, error) {
	if !config.ValidOSVEcosystem(ecosystem) {
		return "", fmt.Errorf("unsupported OSV ecosystem")
	}
	dir := filepath.Join(Cache(c), "osv-scanner", "osv-scalibr", ecosystem)
	for _, name := range []string{"all.zip", "metadata.json"} {
		if err := config.WithinDirectory(Cache(c), filepath.Join(dir, name)); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// Download the entire public ecosystem archive. No project data or package
// names go to OSV. Keep the previous archive until the replacement validates.
func UpdateOSV(ctx context.Context, c config.Config, client *http.Client, ecosystem string) error {
	dir, err := osvDir(c, ecosystem)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".update.lock"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("cannot acquire OSV update lock for %s", ecosystem)
	}
	lock.Close()
	defer os.Remove(lock.Name())
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	hash := sha256.New()
	err = deps.PublicDownloadTo(ctx, client, "https://osv-vulnerabilities.storage.googleapis.com/"+ecosystem+"/all.zip", maxOSVArchive, io.MultiWriter(tmp, hash))
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = validateOSVArchive(ctx, tmp.Name()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, "all.zip")); err != nil {
		return err
	}
	return store.JSON(filepath.Join(dir, "metadata.json"), osvSnapshot{Ecosystem: ecosystem, DownloadedAt: time.Now().UTC(), SHA256: hex.EncodeToString(hash.Sum(nil))})
}

func validateOSVArchive(ctx context.Context, filename string) error {
	z, err := zip.OpenReader(filename)
	if err != nil {
		return fmt.Errorf("invalid OSV archive")
	}
	defer z.Close()
	if len(z.File) == 0 || len(z.File) > 1000000 {
		return fmt.Errorf("invalid OSV archive size")
	}
	var total uint64
	for _, entry := range z.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.Mode().IsRegular() || entry.UncompressedSize64 > 16<<20 || total+entry.UncompressedSize64 > 4<<30 {
			return fmt.Errorf("invalid or oversized OSV archive entry")
		}
		total += entry.UncompressedSize64
		f, err := entry.Open()
		if err != nil {
			return fmt.Errorf("unreadable OSV archive entry")
		}
		b, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
		f.Close()
		var record struct{ ID string }
		if err != nil || uint64(len(b)) != entry.UncompressedSize64 || json.Unmarshal(b, &record) != nil || record.ID == "" {
			return fmt.Errorf("invalid OSV advisory in archive")
		}
	}
	return nil
}

func InspectOSV(c config.Config, ecosystem string) Status {
	s := Status{Engine: "osv-scanner", Database: ecosystem, State: "invalid", Validation: "SHA256 of local OSV archive, age measured from download"}
	dir, err := osvDir(c, ecosystem)
	if err != nil {
		s.Error = err.Error()
		return s
	}
	s.Path = filepath.Join(dir, "all.zip")
	b, err := store.Read(filepath.Join(dir, "metadata.json"), 4096)
	var m osvSnapshot
	if os.IsNotExist(err) {
		s.State = "missing"
		s.Error = "OSV database missing for " + ecosystem + ". Run sekscan db update with osv_scanner enabled"
		return s
	}
	if err != nil || json.Unmarshal(b, &m) != nil || m.Ecosystem != ecosystem {
		s.Error = "invalid OSV database metadata"
		return s
	}
	s.BuiltAt = m.DownloadedAt
	if err = checkAge(s.BuiltAt, c.MaxDBAge); err != nil {
		s.State = "stale"
		s.Error = err.Error()
		return s
	}
	info, err := os.Lstat(s.Path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxOSVArchive {
		s.Error = "missing or invalid OSV archive"
		return s
	}
	digest, err := store.SHA256(s.Path)
	if err != nil || digest != m.SHA256 {
		s.Error = "OSV archive checksum mismatch"
		return s
	}
	s.State = "ready"
	return s
}
