// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package controlpanel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

const testDirectives = `
SecRule ARGS:id "@eq 0" "id:1,phase:1,deny,status:403,msg:'Invalid id',log"
`

func newTestWAF(t *testing.T, panel *Panel, directives string) coraza.WAF {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithErrorCallback(panel.RecordMatchedRule).
		WithDirectives(directives))
	if err != nil {
		t.Fatalf("unexpected error creating WAF: %v", err)
	}
	return waf
}

func newTestPanel(t *testing.T, opts ...Option) *Panel {
	t.Helper()
	panel := New(opts...)
	panel.SetWAF(newTestWAF(t, panel, testDirectives))
	return panel
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	})
}

func doGet(t *testing.T, url string) int {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatalf("unexpected error performing request: %v", err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestWrapHandlerCounters(t *testing.T) {
	panel := newTestPanel(t)
	srv := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer srv.Close()

	if want, have := http.StatusOK, doGet(t, srv.URL+"/"); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}
	if want, have := http.StatusForbidden, doGet(t, srv.URL+"/?id=0"); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}

	stats := panel.Stats()
	if want, have := uint64(2), stats.TotalRequests; want != have {
		t.Errorf("unexpected total requests, want %d, have %d", want, have)
	}
	if want, have := uint64(1), stats.BlockedRequests; want != have {
		t.Errorf("unexpected blocked requests, want %d, have %d", want, have)
	}
	if want, have := uint64(1), stats.MatchedEvents; want != have {
		t.Errorf("unexpected matched events, want %d, have %d", want, have)
	}
	if want, have := 1, len(stats.TopRules); want != have {
		t.Fatalf("unexpected top rules count, want %d, have %d", want, have)
	}
	if want, have := 1, stats.TopRules[0].RuleID; want != have {
		t.Errorf("unexpected top rule id, want %d, have %d", want, have)
	}

	events := panel.Events(0)
	if want, have := 1, len(events); want != have {
		t.Fatalf("unexpected events count, want %d, have %d", want, have)
	}
	ev := events[0]
	if want, have := 1, ev.RuleID; want != have {
		t.Errorf("unexpected event rule id, want %d, have %d", want, have)
	}
	if want, have := "/?id=0", ev.URI; want != have {
		t.Errorf("unexpected event URI, want %q, have %q", want, have)
	}
	if !ev.Disruptive {
		t.Errorf("expected event to be disruptive")
	}
	if ev.TransactionID == "" {
		t.Errorf("expected event to have a transaction ID")
	}
}

func TestWrapHandlerBypass(t *testing.T) {
	panel := newTestPanel(t)
	srv := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer srv.Close()

	panel.SetBypass(true)
	if want, have := http.StatusOK, doGet(t, srv.URL+"/?id=0"); want != have {
		t.Fatalf("unexpected status code while bypassed, want %d, have %d", want, have)
	}
	panel.SetBypass(false)
	if want, have := http.StatusForbidden, doGet(t, srv.URL+"/?id=0"); want != have {
		t.Fatalf("unexpected status code after re-enabling, want %d, have %d", want, have)
	}

	stats := panel.Stats()
	if want, have := uint64(1), stats.BypassedRequests; want != have {
		t.Errorf("unexpected bypassed requests, want %d, have %d", want, have)
	}
}

func TestWrapHandlerWithoutWAF(t *testing.T) {
	panel := New()
	srv := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer srv.Close()

	if want, have := http.StatusOK, doGet(t, srv.URL+"/?id=0"); want != have {
		t.Fatalf("unexpected status code without WAF, want %d, have %d", want, have)
	}
}

func TestEventsRingBuffer(t *testing.T) {
	panel := newTestPanel(t, WithMaxEvents(3))
	srv := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer srv.Close()

	for i := 0; i < 5; i++ {
		doGet(t, fmt.Sprintf("%s/?id=0&n=%d", srv.URL, i))
	}

	events := panel.Events(0)
	if want, have := 3, len(events); want != have {
		t.Fatalf("unexpected events count, want %d, have %d", want, have)
	}
	// Most recent first
	for i, wantN := range []string{"n=4", "n=3", "n=2"} {
		if !strings.Contains(events[i].URI, wantN) {
			t.Errorf("unexpected event order at %d, want URI containing %q, have %q", i, wantN, events[i].URI)
		}
	}

	if limited := panel.Events(2); len(limited) != 2 {
		t.Errorf("unexpected limited events count, want 2, have %d", len(limited))
	}
}

func TestResetStats(t *testing.T) {
	panel := newTestPanel(t)
	srv := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer srv.Close()

	doGet(t, srv.URL+"/?id=0")
	panel.ResetStats()

	stats := panel.Stats()
	if stats.TotalRequests != 0 || stats.BlockedRequests != 0 || stats.MatchedEvents != 0 {
		t.Errorf("expected zeroed stats, have %+v", stats)
	}
	if len(panel.Events(0)) != 0 {
		t.Errorf("expected no events after reset")
	}
}

func TestReload(t *testing.T) {
	panel := newTestPanel(t)

	if err := panel.Reload(); err == nil {
		t.Fatalf("expected an error reloading without a reloader")
	}

	panel.SetReloader(func() (coraza.WAF, error) {
		return nil, errors.New("boom")
	})
	if err := panel.Reload(); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected reloader error, have %v", err)
	}

	reloaded := false
	panel.SetReloader(func() (coraza.WAF, error) {
		reloaded = true
		return newTestWAF(t, panel, testDirectives+`
SecRule ARGS:name "@streq admin" "id:2,phase:1,deny,status:403,msg:'Invalid name',log"
`), nil
	})
	if err := panel.Reload(); err != nil {
		t.Fatalf("unexpected error reloading: %v", err)
	}
	if !reloaded {
		t.Fatalf("expected the reloader to be invoked")
	}
	if want, have := 2, panel.rulesCount(); want != have {
		t.Errorf("unexpected rules count after reload, want %d, have %d", want, have)
	}

	// The swapped-in WAF must serve traffic
	srv := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer srv.Close()
	if want, have := http.StatusForbidden, doGet(t, srv.URL+"/?name=admin"); want != have {
		t.Fatalf("unexpected status code from reloaded WAF, want %d, have %d", want, have)
	}
}

func panelServer(t *testing.T, panel *Panel) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/panel/", http.StripPrefix("/panel", panel.Handler()))
	return httptest.NewServer(mux)
}

func getJSON(t *testing.T, url string, out any) int {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatalf("unexpected error performing request: %v", err)
	}
	defer res.Body.Close()
	if out != nil {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			t.Fatalf("unexpected error decoding response: %v", err)
		}
	}
	return res.StatusCode
}

func postJSON(t *testing.T, url, body string, csrf bool, out any) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("unexpected error creating request: %v", err)
	}
	if csrf {
		req.Header.Set(csrfHeader, "true")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("unexpected error performing request: %v", err)
	}
	defer res.Body.Close()
	if out != nil {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			t.Fatalf("unexpected error decoding response: %v", err)
		}
	}
	return res.StatusCode
}

func TestHandlerDashboard(t *testing.T) {
	panel := newTestPanel(t)
	srv := panelServer(t, panel)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/panel/")
	if err != nil {
		t.Fatalf("unexpected error performing request: %v", err)
	}
	defer res.Body.Close()
	if want, have := http.StatusOK, res.StatusCode; want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}
	if want, have := "text/html; charset=utf-8", res.Header.Get("Content-Type"); want != have {
		t.Errorf("unexpected content type, want %q, have %q", want, have)
	}
	if res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("expected a Content-Security-Policy header")
	}
}

func TestHandlerStatus(t *testing.T) {
	panel := newTestPanel(t)
	srv := panelServer(t, panel)
	defer srv.Close()

	var status statusResponse
	if want, have := http.StatusOK, getJSON(t, srv.URL+"/panel/api/status", &status); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}
	if want, have := "active", status.Engine; want != have {
		t.Errorf("unexpected engine, want %q, have %q", want, have)
	}
	if want, have := 1, status.RulesCount; want != have {
		t.Errorf("unexpected rules count, want %d, have %d", want, have)
	}
	if status.ReloadSupported {
		t.Errorf("expected reload to be unsupported")
	}

	panel.SetBypass(true)
	getJSON(t, srv.URL+"/panel/api/status", &status)
	if want, have := "bypass", status.Engine; want != have {
		t.Errorf("unexpected engine while bypassed, want %q, have %q", want, have)
	}
}

func TestHandlerStatsAndEvents(t *testing.T) {
	panel := newTestPanel(t)
	app := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer app.Close()
	srv := panelServer(t, panel)
	defer srv.Close()

	doGet(t, app.URL+"/?id=0")

	var stats Stats
	if want, have := http.StatusOK, getJSON(t, srv.URL+"/panel/api/stats", &stats); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}
	if want, have := uint64(1), stats.BlockedRequests; want != have {
		t.Errorf("unexpected blocked requests, want %d, have %d", want, have)
	}

	var events struct {
		Events []Event `json:"events"`
	}
	if want, have := http.StatusOK, getJSON(t, srv.URL+"/panel/api/events?limit=10", &events); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}
	if want, have := 1, len(events.Events); want != have {
		t.Fatalf("unexpected events count, want %d, have %d", want, have)
	}

	if want, have := http.StatusBadRequest, getJSON(t, srv.URL+"/panel/api/events?limit=nope", nil); want != have {
		t.Errorf("unexpected status code for invalid limit, want %d, have %d", want, have)
	}
}

func TestHandlerControls(t *testing.T) {
	panel := newTestPanel(t)
	panel.SetReloader(func() (coraza.WAF, error) {
		return newTestWAF(t, panel, testDirectives), nil
	})
	srv := panelServer(t, panel)
	defer srv.Close()

	// CSRF guard: POST without the header is rejected
	if want, have := http.StatusForbidden, postJSON(t, srv.URL+"/panel/api/bypass", `{"enabled":true}`, false, nil); want != have {
		t.Fatalf("unexpected status code without CSRF header, want %d, have %d", want, have)
	}
	if panel.Bypassed() {
		t.Fatalf("bypass must not be enabled by a rejected request")
	}

	var bypassRes struct {
		Bypassed bool `json:"bypassed"`
	}
	if want, have := http.StatusOK, postJSON(t, srv.URL+"/panel/api/bypass", `{"enabled":true}`, true, &bypassRes); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}
	if !bypassRes.Bypassed || !panel.Bypassed() {
		t.Fatalf("expected bypass to be enabled")
	}
	if want, have := http.StatusBadRequest, postJSON(t, srv.URL+"/panel/api/bypass", `not json`, true, nil); want != have {
		t.Errorf("unexpected status code for invalid body, want %d, have %d", want, have)
	}

	var reloadRes struct {
		RulesCount int `json:"rulesCount"`
	}
	if want, have := http.StatusOK, postJSON(t, srv.URL+"/panel/api/reload", "", true, &reloadRes); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}
	if want, have := 1, reloadRes.RulesCount; want != have {
		t.Errorf("unexpected rules count, want %d, have %d", want, have)
	}

	if want, have := http.StatusOK, postJSON(t, srv.URL+"/panel/api/stats/reset", "", true, nil); want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}

	// Reload failures surface as HTTP 500
	panel.SetReloader(func() (coraza.WAF, error) {
		return nil, errors.New("boom")
	})
	if want, have := http.StatusInternalServerError, postJSON(t, srv.URL+"/panel/api/reload", "", true, nil); want != have {
		t.Errorf("unexpected status code for failed reload, want %d, have %d", want, have)
	}
}

func TestHandlerBasicAuth(t *testing.T) {
	panel := newTestPanel(t, WithBasicAuth("admin", "s3cret"))
	srv := panelServer(t, panel)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/panel/api/status")
	if err != nil {
		t.Fatalf("unexpected error performing request: %v", err)
	}
	res.Body.Close()
	if want, have := http.StatusUnauthorized, res.StatusCode; want != have {
		t.Fatalf("unexpected status code without credentials, want %d, have %d", want, have)
	}
	if res.Header.Get("WWW-Authenticate") == "" {
		t.Errorf("expected a WWW-Authenticate header")
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/panel/api/status", nil)
	req.SetBasicAuth("admin", "wrong")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("unexpected error performing request: %v", err)
	}
	res.Body.Close()
	if want, have := http.StatusUnauthorized, res.StatusCode; want != have {
		t.Fatalf("unexpected status code with wrong credentials, want %d, have %d", want, have)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/panel/api/status", nil)
	req.SetBasicAuth("admin", "s3cret")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("unexpected error performing request: %v", err)
	}
	res.Body.Close()
	if want, have := http.StatusOK, res.StatusCode; want != have {
		t.Fatalf("unexpected status code with valid credentials, want %d, have %d", want, have)
	}
}

// TestConcurrentUsage is meant to be run with the race detector: it
// exercises the counters, the events buffer and WAF swapping from
// concurrent goroutines.
func TestConcurrentUsage(t *testing.T) {
	panel := newTestPanel(t)
	panel.SetReloader(func() (coraza.WAF, error) {
		return newTestWAF(t, panel, testDirectives), nil
	})
	srv := httptest.NewServer(panel.WrapHandler(okHandler()))
	defer srv.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if n%2 == 0 {
					doGet(t, srv.URL+"/?id=0")
				} else {
					doGet(t, srv.URL+"/")
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 5; j++ {
			if err := panel.Reload(); err != nil {
				t.Errorf("unexpected error reloading: %v", err)
			}
			panel.Stats()
			panel.Events(10)
		}
	}()
	wg.Wait()

	stats := panel.Stats()
	if want, have := uint64(80), stats.TotalRequests; want != have {
		t.Errorf("unexpected total requests, want %d, have %d", want, have)
	}
	if want, have := uint64(40), stats.BlockedRequests; want != have {
		t.Errorf("unexpected blocked requests, want %d, have %d", want, have)
	}
}
