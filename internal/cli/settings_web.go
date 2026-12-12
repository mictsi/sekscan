package cli

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"sekscan/internal/batch"
	"sekscan/internal/config"
	"sekscan/internal/ui"
)

var settingsTemplate = template.Must(template.ParseFS(historyAssets, "historyweb/settings.html"))

type settingsEditor struct {
	history   http.Handler
	rt        *appRuntime
	key, path string
	ctx       context.Context
	stop      context.CancelFunc
	mu        sync.Mutex
	state     registryState
	cancel    context.CancelFunc
	done      sync.WaitGroup
}

type registryState struct {
	Stored  bool         `json:"stored"`
	Running bool         `json:"running"`
	Message string       `json:"message"`
	Plan    []batch.Job  `json:"plan,omitempty"`
	Result  *batchResult `json:"result,omitempty"`
}

func newSettingsEditor(parent context.Context, rt *appRuntime, history http.Handler) (*settingsEditor, error) {
	// Configuration can contain executable definitions. Bind edits and scans to
	// a private, per-process key even when other users can reach the loopback port.
	f, err := os.CreateTemp("", "sekscan-settings-*.key")
	if err != nil {
		return nil, fmt.Errorf("cannot create private settings key: %w", err)
	}
	key := rand.Text()
	_, err = f.WriteString(key + "\n")
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return nil, fmt.Errorf("cannot save private settings key")
	}
	ctx, stop := context.WithCancel(parent)
	return &settingsEditor{rt: rt, history: history, key: key, path: f.Name(), ctx: ctx, stop: stop}, nil
}

func (s *settingsEditor) close() {
	s.mu.Lock()
	s.stop()
	s.mu.Unlock()
	s.done.Wait()
	_ = os.Remove(s.path)
}

func (s *settingsEditor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/settings" {
		s.history.ServeHTTP(w, r)
		return
	}
	c := s.rt.Config
	shell, err := ui.Shell(ui.ShellOptions{Active: "settings", Settings: true, Namespace: c.Project.Namespace, Driver: c.Storage.Driver, Breadcrumbs: []ui.Crumb{{Label: "Portfolio", URL: "/"}, {Label: "Settings"}}})
	if err != nil {
		http.Error(w, "render failed", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_ = settingsTemplate.Execute(w, struct {
		Shell   template.HTML
		KeyFile string
	}{shell, s.path})
}

type settingsRequest struct {
	Action   string          `json:"action"`
	Revision string          `json:"revision"`
	Text     string          `json:"text"`
	Scan     registryRequest `json:"scan"`
}

// Only the origin-checked, JSON-only POST endpoint reaches this method.
func (s *settingsEditor) ServeSettings(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Sekscan-Key")), []byte(s.key)) != 1 {
		http.Error(w, "Enter the current settings key from the local file.", 403)
		return
	}
	var req settingsRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 9<<20))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid settings request.", 400)
		return
	}
	selection := s.rt.Selection
	switch req.Action {
	case "load", "save":
		var doc config.Document
		var err error
		if req.Action == "load" {
			doc, err = selection.ReadDocument()
		} else {
			doc, err = selection.SaveDocument(req.Text, req.Revision)
		}
		if errors.Is(err, config.ErrChanged) {
			http.Error(w, err.Error(), 409)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		defaults := config.Default()
		writeHistoryJSON(w, map[string]any{"document": doc, "checks": defaults.Checks, "policy": defaults.Policy, "timeout": defaults.Timeout})
	case "scan":
		doc, err := selection.ReadDocument()
		if err != nil || doc.Revision != req.Revision {
			http.Error(w, config.ErrChanged.Error(), 409)
			return
		}
		c, err := selection.ValidateDocument(doc.Text)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if c.Storage != s.rt.Config.Storage || c.Project.Namespace != s.rt.Config.Project.Namespace || c.Paths != s.rt.FilePaths {
			http.Error(w, "Restart the dashboard after changes to storage, workspace paths or namespace.", 409)
			return
		}
		// The original directory overrides are still authoritative for this server.
		c.Paths = s.rt.Config.Paths
		if err := c.ValidatePortable(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ctx.Err() != nil || s.state.Running {
			http.Error(w, "A registry task is already running or the app is stopping.", 409)
			return
		}
		ctx, cancel := context.WithCancel(s.ctx)
		s.cancel = cancel
		s.state = registryState{Stored: c.Storage.Enabled, Running: true, Message: "Resolving image references…"}
		s.done.Add(1)
		go s.runRegistries(ctx, c, req.Scan)
		writeHistoryJSON(w, s.state)
	case "status", "cancel":
		s.mu.Lock()
		defer s.mu.Unlock()
		if req.Action == "cancel" && s.state.Running {
			s.cancel()
			s.state.Message = "Stopping…"
		}
		writeHistoryJSON(w, s.state)
	default:
		http.Error(w, "Unknown settings action.", 400)
	}
}

func (s *settingsEditor) runRegistries(ctx context.Context, c config.Config, req registryRequest) {
	defer s.done.Done()
	jobs, err := registryJobs(ctx, c.Registries, req, craneList(c))
	if err == nil && !req.Plan {
		notify := func(result batchResult) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.state.Result = &result
			s.state.Message = fmt.Sprintf("%d of %d completed", result.Completed, result.Total)
		}
		common := &common{tools: c.Paths.Bin, cache: c.Paths.Cache}
		_, err = executeBatch(ctx, c, common, jobs, filepath.Join(c.Paths.Data, "registry-reports"), "GITHUB_TOKEN", true, false, io.Discard, io.Discard, notify)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.cancel()
	s.state.Running = false
	switch {
	case ctx.Err() != nil:
		s.state.Message = "Registry task cancelled."
	case err != nil:
		s.state.Message = err.Error()
	case req.Plan:
		s.state.Plan = jobs
		s.state.Message = "Preview complete. No images downloaded."
	case s.state.Result != nil:
		b := s.state.Result
		s.state.Message = fmt.Sprintf("%d passed · %d failed policy · %d incomplete · %d skipped", b.Passed, b.Failed, b.Incomplete, b.Skipped)
	}
}
