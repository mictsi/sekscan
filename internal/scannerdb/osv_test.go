package scannerdb

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sekscan/internal/config"
	"sekscan/internal/store"
)

func TestOSVOfflinePreparation(t *testing.T) {
	c := config.Default()
	c.ResolvePaths(t.TempDir())
	c.Checks = config.Checks{OSVScanner: true}
	c.OSVEcosystems = []string{"npm"}
	ctx := context.Background()
	var body bytes.Buffer
	z := zip.NewWriter(&body)
	w, err := z.Create("TEST-1.json")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, `{"id":"TEST-1"}`)
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: dbTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected OSV request", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body.Bytes()))}, nil
	})}
	if st := InspectOSV(c, "npm"); st.State != "missing" {
		t.Fatal(st)
	}
	if err = UpdateOSV(ctx, c, client, "../npm"); err == nil {
		t.Fatal("accepted unsafe ecosystem")
	}
	if err = UpdateOSV(ctx, c, client, "npm"); err != nil {
		t.Fatal(err)
	}
	body.Reset()
	body.WriteString("invalid")
	if err = UpdateOSV(ctx, c, client, "npm"); err == nil {
		t.Fatal("invalid update passed")
	}
	status := Statuses(ctx, c, nil, false, false)
	if len(status) != 1 || status[0].State != "ready" {
		t.Fatal(status)
	}
	bundle := filepath.Join(t.TempDir(), "osv.tar.gz")
	if err = store.ExportBundle(c.Paths.Cache, bundle); err != nil {
		t.Fatal(err)
	}
	c.Paths.Cache = t.TempDir()
	if err = store.ImportBundle(c.Paths.Cache, bundle); err != nil {
		t.Fatal(err)
	}
	st := InspectOSV(c, "npm")
	if st.State != "ready" {
		t.Fatal(st)
	}
	metadata := filepath.Join(filepath.Dir(st.Path), "metadata.json")
	b, err := os.ReadFile(metadata)
	var m osvSnapshot
	if err != nil || json.Unmarshal(b, &m) != nil {
		t.Fatal(err)
	}
	m.DownloadedAt = time.Now().Add(-240 * time.Hour)
	if err = store.JSON(metadata, m); err != nil {
		t.Fatal(err)
	}
	if got := InspectOSV(c, "npm"); got.State != "stale" {
		t.Fatal(got)
	}
	if err = os.WriteFile(metadata, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(st.Path, []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := InspectOSV(c, "npm"); got.State != "invalid" {
		t.Fatal(got)
	}
}
