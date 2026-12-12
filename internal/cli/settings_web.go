package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"path/filepath"
	"sync"

	"sekscan/internal/batch"
	"sekscan/internal/config"
	"sekscan/internal/deps"
	"sekscan/internal/ui"
)

var settingsTemplate = template.Must(template.ParseFS(historyAssets, "historyweb/settings.html"))

type settingsEditor struct {
	history http.Handler
	rt      *appRuntime
	ctx     context.Context
	stop    context.CancelFunc
	mu      sync.Mutex
	state   registryState
	cancel  context.CancelFunc
	done    sync.WaitGroup
}

type registryState struct {
	Stored  bool         `json:"stored"`
	Running bool         `json:"running"`
	Message string       `json:"message"`
	Plan    []batch.Job  `json:"plan,omitempty"`
	Result  *batchResult `json:"result,omitempty"`
}

func newSettingsEditor(parent context.Context, rt *appRuntime, history http.Handler) *settingsEditor {
	ctx, stop := context.WithCancel(parent)
	return &settingsEditor{rt: rt, history: history, ctx: ctx, stop: stop}
}

func (s *settingsEditor) close() {
	s.mu.Lock()
	s.stop()
	s.mu.Unlock()
	s.done.Wait()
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
	_ = settingsTemplate.Execute(w, shell)
}

type settingsRequest struct {
	Action   string          `json:"action"`
	Revision string          `json:"revision"`
	Text     string          `json:"text"`
	Scan     registryRequest `json:"scan"`
}

// Apply directory overrides only while the file still selects the same
// workspace. Saving new paths validates the installation they will select.
func (s *settingsEditor) resolveChecks(c *config.Config) map[string]bool {
	if c.Paths == s.rt.FilePaths {
		c.Paths = s.rt.Config.Paths
	}
	installed := deps.InstalledChecks(*c)
	c.ResolveChecks(installed)
	return installed
}

// Only the origin-checked, JSON-only POST endpoint reaches this method.
func (s *settingsEditor) ServeSettings(w http.ResponseWriter, r *http.Request) {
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
		var installed map[string]bool
		if req.Action == "load" {
			doc, err = selection.ReadDocument()
			if err == nil {
				c, parseErr := selection.ValidateDocument(doc.Text)
				if parseErr != nil {
					c = s.rt.Config
				}
				installed = s.resolveChecks(&c)
			}
		} else {
			var c config.Config
			c, err = selection.ValidateDocument(req.Text)
			if err == nil {
				installed = s.resolveChecks(&c)
				err = c.Validate()
			}
			if err == nil {
				doc, err = selection.SaveDocument(req.Text, req.Revision)
			}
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
		defaults.ResolveChecks(installed)
		writeHistoryJSON(w, map[string]any{"document": doc, "checks": defaults.Checks, "automatic": installed, "policy": defaults.Policy, "timeout": defaults.Timeout})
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
		s.resolveChecks(&c)
		if err := c.ValidatePortable(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := c.Validate(); err != nil {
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
		ready := 0
		for _, job := range jobs {
			if job.PlanError == "" {
				ready++
			}
		}
		s.state.Message = fmt.Sprintf("Preview · %d images ready · %d incomplete", ready, len(jobs)-ready)
	case s.state.Result != nil:
		b := s.state.Result
		s.state.Message = fmt.Sprintf("%d passed · %d failed policy · %d incomplete · %d skipped", b.Passed, b.Failed, b.Incomplete, b.Skipped)
	}
}
