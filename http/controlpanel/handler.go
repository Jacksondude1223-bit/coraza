// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package controlpanel

import (
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

//go:embed dashboard.html
var dashboardHTML []byte

// csrfHeader must be present on every state-changing (POST) API request.
// HTML forms cannot set custom headers and cross-origin scripts cannot
// either without a CORS preflight (which the panel never grants), so the
// requirement rules out cross-site request forgery. The dashboard sets it
// on its own requests; API clients must do the same, e.g.:
//
//	curl -X POST -H "X-Coraza-Panel: true" http://127.0.0.1:8090/panel/api/reload
const csrfHeader = "X-Coraza-Panel"

// statusResponse is the payload of GET api/status.
type statusResponse struct {
	// Engine is "active", "bypass" or "unconfigured" (no WAF set).
	Engine          string     `json:"engine"`
	UptimeSeconds   int64      `json:"uptimeSeconds"`
	RulesCount      int        `json:"rulesCount"`
	ReloadSupported bool       `json:"reloadSupported"`
	LastReload      *time.Time `json:"lastReload,omitempty"`
}

// Handler returns the control panel handler, serving the dashboard at "/"
// and the JSON API under "/api/". Mount it under a dedicated prefix,
// stripping the prefix so that the panel sees root-relative paths:
//
//	mux.Handle("/panel/", http.StripPrefix("/panel", panel.Handler()))
//
// The API:
//
//	GET  /api/status       engine state, uptime and rules count
//	GET  /api/stats        traffic counters and top matched rules
//	GET  /api/events       recent events, newest first (?limit=N)
//	POST /api/bypass       {"enabled": bool} toggles the bypass switch
//	POST /api/reload       rebuilds the WAF via the registered reloader
//	POST /api/stats/reset  zeroes counters and clears events
//
// POST requests additionally require the "X-Coraza-Panel" header to be
// present (any value) as a cross-site request forgery guard.
func (p *Panel) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", p.serveDashboard)
	mux.HandleFunc("GET /api/status", p.serveStatus)
	mux.HandleFunc("GET /api/stats", p.serveStats)
	mux.HandleFunc("GET /api/events", p.serveEvents)
	mux.HandleFunc("POST /api/bypass", p.serveBypass)
	mux.HandleFunc("POST /api/reload", p.serveReload)
	mux.HandleFunc("POST /api/stats/reset", p.serveStatsReset)

	return p.protect(mux)
}

// protect wraps the panel routes with the security response headers, the
// CSRF guard for state-changing requests and, when configured, HTTP
// basic authentication.
func (p *Panel) protect(next http.Handler) http.Handler {
	authEnabled := p.authUsername != "" && p.authPassword != ""
	userSum := sha256.Sum256([]byte(p.authUsername))
	passSum := sha256.Sum256([]byte(p.authPassword))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		if authEnabled {
			user, pass, ok := r.BasicAuth()
			if !ok || !constantTimeEqual(user, userSum) || !constantTimeEqual(pass, passSum) {
				w.Header().Set("WWW-Authenticate", `Basic realm="Coraza control panel", charset="UTF-8"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) == "" {
			writeJSONError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// constantTimeEqual compares a credential against a precomputed sha256
// sum without leaking the comparison outcome, nor the credential length,
// through timing.
func constantTimeEqual(value string, sum [sha256.Size]byte) bool {
	valueSum := sha256.Sum256([]byte(value))
	return subtle.ConstantTimeCompare(valueSum[:], sum[:]) == 1
}

func (p *Panel) serveDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:")
	_, _ = w.Write(dashboardHTML)
}

func (p *Panel) serveStatus(w http.ResponseWriter, r *http.Request) {
	engine := "active"
	switch {
	case p.WAF() == nil:
		engine = "unconfigured"
	case p.Bypassed():
		engine = "bypass"
	}

	p.mu.RLock()
	reloadSupported := p.reloader != nil
	lastReload := p.lastReload
	p.mu.RUnlock()

	res := statusResponse{
		Engine:          engine,
		UptimeSeconds:   int64(time.Since(p.startTime).Seconds()),
		RulesCount:      p.rulesCount(),
		ReloadSupported: reloadSupported,
	}
	if !lastReload.IsZero() {
		res.LastReload = &lastReload
	}
	writeJSON(w, http.StatusOK, res)
}

func (p *Panel) serveStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, p.Stats())
}

func (p *Panel) serveEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = parsed
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": p.Events(limit)})
}

func (p *Panel) serveBypass(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body, expected {\"enabled\": bool}")
		return
	}
	p.SetBypass(req.Enabled)
	writeJSON(w, http.StatusOK, map[string]bool{"bypassed": p.Bypassed()})
}

func (p *Panel) serveReload(w http.ResponseWriter, r *http.Request) {
	if err := p.Reload(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rulesCount": p.rulesCount()})
}

func (p *Panel) serveStatsReset(w http.ResponseWriter, r *http.Request) {
	p.ResetStats()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// The status line is already sent, an encoding error cannot be reported
	_ = json.NewEncoder(w).Encode(body)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
