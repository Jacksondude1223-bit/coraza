// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

// Package controlpanel provides an embeddable web control panel for a
// Coraza WAF instance. It exposes a self-contained HTML dashboard and a
// small JSON API to observe live traffic statistics, inspect the most
// recently matched rules and operate the WAF at runtime (bypass the
// engine, hot-reload rules and reset counters).
//
// The panel integrates with the plain net/http middleware shipped in
// github.com/corazawaf/coraza/v3/http:
//
//	panel := controlpanel.New()
//	waf, _ := coraza.NewWAF(coraza.NewWAFConfig().
//		WithErrorCallback(panel.RecordMatchedRule).
//		WithDirectivesFromFile("coraza.conf"))
//	panel.SetWAF(waf)
//
//	mux := http.NewServeMux()
//	mux.Handle("/panel/", http.StripPrefix("/panel", panel.Handler()))
//	mux.Handle("/", panel.WrapHandler(app))
//
// The dashboard and API are served by Handler(). WrapHandler protects the
// application with the panel's current WAF, exactly like http.WrapHandler,
// while keeping the traffic counters up to date and honoring the bypass
// switch. The panel is safe for concurrent use.
//
// The panel exposes operational controls, so it should never be reachable
// from untrusted networks: mount it on an internal listener or protect it
// with WithBasicAuth (or both).
package controlpanel

import (
	"errors"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
)

// defaultMaxEvents is the default capacity of the recent events buffer.
const defaultMaxEvents = 256

// Event is a single matched rule captured by the panel.
type Event struct {
	Timestamp     time.Time `json:"timestamp"`
	TransactionID string    `json:"transactionId"`
	RuleID        int       `json:"ruleId"`
	Severity      string    `json:"severity"`
	Message       string    `json:"message"`
	Data          string    `json:"data"`
	URI           string    `json:"uri"`
	ClientIP      string    `json:"clientIp"`
	Disruptive    bool      `json:"disruptive"`
}

// RuleHits aggregates how often a rule has matched since the stats were
// last reset.
type RuleHits struct {
	RuleID   int    `json:"ruleId"`
	Count    uint64 `json:"count"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// Stats is a snapshot of the panel counters.
type Stats struct {
	// TotalRequests is the number of requests seen by WrapHandler.
	TotalRequests uint64 `json:"totalRequests"`
	// BlockedRequests is the number of requests interrupted by the WAF
	// during the request phases, i.e. requests that never reached the
	// protected application.
	BlockedRequests uint64 `json:"blockedRequests"`
	// BypassedRequests is the number of requests served while the panel
	// bypass switch was enabled.
	BypassedRequests uint64 `json:"bypassedRequests"`
	// MatchedEvents is the number of matched rules recorded via
	// RecordMatchedRule.
	MatchedEvents uint64 `json:"matchedEvents"`
	// Since is the time the counters were started or last reset.
	Since time.Time `json:"since"`
	// TopRules lists the most frequently matched rules, ordered by hit
	// count descending.
	TopRules []RuleHits `json:"topRules"`
}

// Option configures a Panel.
type Option func(*Panel)

// WithBasicAuth protects the dashboard and the API with HTTP basic
// authentication. Both username and password must be non-empty for the
// protection to be enabled.
func WithBasicAuth(username, password string) Option {
	return func(p *Panel) {
		p.authUsername = username
		p.authPassword = password
	}
}

// WithMaxEvents sets the capacity of the recent events buffer. Values
// lower than 1 leave the default capacity in place.
func WithMaxEvents(n int) Option {
	return func(p *Panel) {
		if n > 0 {
			p.maxEvents = n
		}
	}
}

// Panel is a web control panel bound to a Coraza WAF instance. The zero
// value is not usable, use New to create one.
type Panel struct {
	waf atomic.Value // holds wafHolder

	bypass atomic.Bool

	totalRequests    atomic.Uint64
	blockedRequests  atomic.Uint64
	bypassedRequests atomic.Uint64
	matchedEvents    atomic.Uint64

	authUsername string
	authPassword string
	maxEvents    int
	startTime    time.Time

	mu         sync.RWMutex
	events     []Event // ring buffer, next write at eventsNext
	eventsNext int
	eventsFull bool
	ruleHits   map[int]*RuleHits
	statsSince time.Time
	reloader   func() (coraza.WAF, error)
	lastReload time.Time
}

// wafHolder wraps the WAF interface value so that atomic.Value always
// stores a single concrete type regardless of the WAF implementation.
type wafHolder struct {
	waf coraza.WAF
}

// New creates a Panel. The WAF to operate on is provided afterwards with
// SetWAF, so that the WAF configuration can reference the panel's
// RecordMatchedRule callback:
//
//	panel := controlpanel.New()
//	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
//		WithErrorCallback(panel.RecordMatchedRule).
//		WithDirectivesFromFile("coraza.conf"))
//	// handle err
//	panel.SetWAF(waf)
func New(opts ...Option) *Panel {
	p := &Panel{
		maxEvents:  defaultMaxEvents,
		startTime:  time.Now(),
		statsSince: time.Now(),
		ruleHits:   map[int]*RuleHits{},
	}
	for _, opt := range opts {
		opt(p)
	}
	p.events = make([]Event, p.maxEvents)
	return p
}

// SetWAF atomically replaces the WAF used by WrapHandler. It may be
// called at any time, including while requests are being served;
// in-flight transactions keep using the WAF they were created from.
func (p *Panel) SetWAF(waf coraza.WAF) {
	p.waf.Store(wafHolder{waf: waf})
}

// WAF returns the WAF currently used by the panel, or nil if none has
// been set.
func (p *Panel) WAF() coraza.WAF {
	if h, ok := p.waf.Load().(wafHolder); ok {
		return h.waf
	}
	return nil
}

// SetReloader registers the function used to rebuild the WAF when a
// reload is requested from the dashboard or via the API. The function
// must return a fully initialized WAF; on success the panel swaps it in
// and closes the previous instance if it implements io.Closer.
func (p *Panel) SetReloader(fn func() (coraza.WAF, error)) {
	p.mu.Lock()
	p.reloader = fn
	p.mu.Unlock()
}

// Reload rebuilds the WAF using the function registered with SetReloader
// and atomically swaps it in. It returns an error if no reloader is
// registered or if the reloader fails, in which case the current WAF
// stays in place.
func (p *Panel) Reload() error {
	p.mu.RLock()
	reloader := p.reloader
	p.mu.RUnlock()
	if reloader == nil {
		return errors.New("no reloader configured")
	}

	waf, err := reloader()
	if err != nil {
		return err
	}
	if waf == nil {
		return errors.New("reloader returned a nil WAF")
	}

	old := p.WAF()
	p.SetWAF(waf)
	p.mu.Lock()
	p.lastReload = time.Now()
	p.mu.Unlock()

	// Release resources cached by the previous instance. In-flight
	// transactions are unaffected as they hold their own references.
	if closer, ok := old.(experimental.WAFCloser); ok {
		return closer.Close()
	}
	return nil
}

// SetBypass enables or disables the bypass switch. While bypassed,
// WrapHandler forwards requests straight to the protected application
// without creating WAF transactions.
func (p *Panel) SetBypass(enabled bool) {
	p.bypass.Store(enabled)
}

// Bypassed reports whether the bypass switch is enabled.
func (p *Panel) Bypassed() bool {
	return p.bypass.Load()
}

// RecordMatchedRule records a matched rule in the panel counters and the
// recent events buffer. Wire it into the WAF configuration with
// coraza.NewWAFConfig().WithErrorCallback(panel.RecordMatchedRule). To
// keep an existing callback, call both from a small wrapper function.
func (p *Panel) RecordMatchedRule(mr types.MatchedRule) {
	if mr == nil {
		return
	}
	p.matchedEvents.Add(1)

	rule := mr.Rule()
	ev := Event{
		Timestamp:     time.Now(),
		TransactionID: mr.TransactionID(),
		Message:       mr.Message(),
		Data:          mr.Data(),
		URI:           mr.URI(),
		ClientIP:      mr.ClientIPAddress(),
		Disruptive:    mr.Disruptive(),
	}
	if rule != nil {
		ev.RuleID = rule.ID()
		ev.Severity = rule.Severity().String()
	}

	p.mu.Lock()
	p.events[p.eventsNext] = ev
	p.eventsNext++
	if p.eventsNext == len(p.events) {
		p.eventsNext = 0
		p.eventsFull = true
	}
	hits, ok := p.ruleHits[ev.RuleID]
	if !ok {
		hits = &RuleHits{RuleID: ev.RuleID, Severity: ev.Severity, Message: ev.Message}
		p.ruleHits[ev.RuleID] = hits
	}
	hits.Count++
	p.mu.Unlock()
}

// Events returns up to limit recorded events, most recent first. A limit
// lower than 1 returns all buffered events.
func (p *Panel) Events(limit int) []Event {
	p.mu.RLock()
	defer p.mu.RUnlock()

	size := p.eventsNext
	if p.eventsFull {
		size = len(p.events)
	}
	if limit < 1 || limit > size {
		limit = size
	}
	out := make([]Event, 0, limit)
	for i := 1; i <= limit; i++ {
		// Walk backwards from the most recently written slot.
		idx := (p.eventsNext - i + len(p.events)) % len(p.events)
		out = append(out, p.events[idx])
	}
	return out
}

// Stats returns a snapshot of the panel counters including the top ten
// matched rules.
func (p *Panel) Stats() Stats {
	s := Stats{
		TotalRequests:    p.totalRequests.Load(),
		BlockedRequests:  p.blockedRequests.Load(),
		BypassedRequests: p.bypassedRequests.Load(),
		MatchedEvents:    p.matchedEvents.Load(),
	}

	p.mu.RLock()
	s.Since = p.statsSince
	s.TopRules = make([]RuleHits, 0, len(p.ruleHits))
	for _, hits := range p.ruleHits {
		s.TopRules = append(s.TopRules, *hits)
	}
	p.mu.RUnlock()

	sort.Slice(s.TopRules, func(i, j int) bool {
		if s.TopRules[i].Count != s.TopRules[j].Count {
			return s.TopRules[i].Count > s.TopRules[j].Count
		}
		return s.TopRules[i].RuleID < s.TopRules[j].RuleID
	})
	if len(s.TopRules) > 10 {
		s.TopRules = s.TopRules[:10]
	}
	return s
}

// ResetStats zeroes all counters and clears the recorded events.
func (p *Panel) ResetStats() {
	p.totalRequests.Store(0)
	p.blockedRequests.Store(0)
	p.bypassedRequests.Store(0)
	p.matchedEvents.Store(0)

	p.mu.Lock()
	p.events = make([]Event, p.maxEvents)
	p.eventsNext = 0
	p.eventsFull = false
	p.ruleHits = map[int]*RuleHits{}
	p.statsSince = time.Now()
	p.mu.Unlock()
}

// rulesCount returns the number of rules loaded in the current WAF, or 0
// if unknown.
func (p *Panel) rulesCount() int {
	if waf, ok := p.WAF().(experimental.WAFWithRules); ok {
		return waf.RulesCount()
	}
	return 0
}

// WrapHandler protects h with the panel's current WAF, keeping the
// panel counters up to date. It behaves like http.WrapHandler from
// github.com/corazawaf/coraza/v3/http, with two differences: the WAF can
// be swapped at runtime (see SetWAF and Reload) and requests are passed
// through unprotected while the bypass switch is enabled. If no WAF has
// been set yet, requests are passed through as well.
func (p *Panel) WrapHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.totalRequests.Add(1)

		if p.bypass.Load() {
			p.bypassedRequests.Add(1)
			h.ServeHTTP(w, r)
			return
		}

		waf := p.WAF()
		if waf == nil {
			h.ServeHTTP(w, r)
			return
		}

		// reached tells whether the WAF interrupted the transaction
		// during the request phases: if it did, the inner handler is
		// never invoked.
		reached := false
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			h.ServeHTTP(w, r)
		})
		txhttp.WrapHandler(waf, inner).ServeHTTP(w, r)
		if !reached {
			p.blockedRequests.Add(1)
		}
	})
}
