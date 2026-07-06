package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/http/controlpanel"
	"github.com/corazawaf/coraza/v3/types"
)

func exampleHandler(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	resBody := "Hello world, transaction not disrupted."

	if body := os.Getenv("RESPONSE_BODY"); body != "" {
		resBody = body
	}

	if h := os.Getenv("RESPONSE_HEADERS"); h != "" {
		key, val, _ := strings.Cut(h, ":")
		w.Header().Set(key, val)
	}

	// The server generates the response
	w.Write([]byte(resBody))
}

func main() {
	server, _ := setupServer()

	fmt.Println("Server is running. Listening port: 8090")
	fmt.Println("Control panel: http://localhost:8090/panel/")

	log.Fatal(http.ListenAndServe(":8090", server))
}

// setupServer builds the WAF, its control panel and the HTTP routes.
// The control panel is mounted under /panel/, outside the WAF-protected
// application routes, and manages the WAF used to protect them: it can
// bypass it, hot-reload the directives file and expose live statistics.
func setupServer() (http.Handler, *controlpanel.Panel) {
	panel := controlpanel.New(panelOptions()...)
	panel.SetReloader(func() (coraza.WAF, error) {
		return createWAF(panel)
	})

	waf, err := createWAF(panel)
	if err != nil {
		log.Fatal(err)
	}
	panel.SetWAF(waf)

	mux := http.NewServeMux()
	mux.Handle("/panel/", http.StripPrefix("/panel", panel.Handler()))
	mux.Handle("/", panel.WrapHandler(http.HandlerFunc(exampleHandler)))
	return mux, panel
}

// panelOptions protects the control panel with HTTP basic authentication
// when both CONTROL_PANEL_USER and CONTROL_PANEL_PASS are set. Without
// them the panel is open, which is only acceptable for local testing.
func panelOptions() []controlpanel.Option {
	user := os.Getenv("CONTROL_PANEL_USER")
	pass := os.Getenv("CONTROL_PANEL_PASS")
	if user != "" && pass != "" {
		return []controlpanel.Option{controlpanel.WithBasicAuth(user, pass)}
	}
	return nil
}

func createWAF(panel *controlpanel.Panel) (coraza.WAF, error) {
	directivesFile := "./default.conf"
	if s := os.Getenv("DIRECTIVES_FILE"); s != "" {
		directivesFile = s
	}

	return coraza.NewWAF(
		coraza.NewWAFConfig().
			WithErrorCallback(func(mr types.MatchedRule) {
				logError(mr)
				panel.RecordMatchedRule(mr)
			}).
			WithDirectivesFromFile(directivesFile),
	)
}

func logError(error types.MatchedRule) {
	msg := error.ErrorLog()
	fmt.Printf("[logError][%s] %s\n", error.Rule().Severity(), msg)
}
