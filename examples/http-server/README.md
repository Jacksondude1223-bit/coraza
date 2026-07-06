# HTTP-Server with Coraza

This example is intended to provide a straightforward way to spin up Coraza and grasp its behaviour.

## Run the example

```bash
go run . 
```

The server will be reachable at `http://localhost:8090`.

```bash
# True positive request (403 Forbidden)
curl -i 'localhost:8090/hello?id=0'
# True negative request (200 OK)
curl -i 'localhost:8090/hello'
```

You can customise the rules to be used by using the `DIRECTIVES_FILE` environment variable to load a directives file:

```bash
DIRECTIVES_FILE=my_directives.conf go run . 
```

You can also customise response body and response headers by using `RESPONSE_HEADERS` and `RESPONSE_BODY` environment variables respectively:

```bash
RESPONSE_BODY=creditcard go run . 
```

And then

```bash
# True positive request (403 Forbidden) due to matching response body
curl -i 'localhost:8090/hello'
```

## Control panel

The example mounts the [Coraza control panel](https://github.com/corazawaf/coraza/tree/main/http/controlpanel) at `http://localhost:8090/panel/`. It shows live traffic counters, the most frequently matched rules and the latest security events, and lets you bypass the WAF, hot-reload the directives file and reset the statistics at runtime.

The same data and controls are available as a JSON API:

```bash
# Live counters and top matched rules
curl -s 'localhost:8090/panel/api/stats'
# Engine state, uptime and rules count
curl -s 'localhost:8090/panel/api/status'
# Latest events (matched rules)
curl -s 'localhost:8090/panel/api/events?limit=10'
# Hot-reload the directives file (picks up edits to default.conf)
curl -s -X POST -H 'X-Coraza-Panel: true' 'localhost:8090/panel/api/reload'
# Temporarily bypass the WAF
curl -s -X POST -H 'X-Coraza-Panel: true' -d '{"enabled":true}' 'localhost:8090/panel/api/bypass'
```

State-changing requests require the `X-Coraza-Panel` header as a CSRF guard. To protect the panel with HTTP basic authentication, set credentials via environment variables:

```bash
CONTROL_PANEL_USER=admin CONTROL_PANEL_PASS=changeme go run .
```

Without credentials the panel is open to anyone who can reach the server, which is only acceptable for local testing.

## Customize WAF rules

The configuration of the WAF relies on [default.conf](https://github.com/corazawaf/coraza/blob/main/examples/http-server/default.conf). Feel free to play with it.

## Customize server behaviour

The following snippet shows an example of code that may be added to the [exampleHandler](https://github.com/corazawaf/coraza/blob/main/examples/http-server/main.go#L17) in order to make the example capable of echoing the body request. It comes in handy for testing rules that match the response body.

```go
func exampleHandler(w http.ResponseWriter, req *http.Request) {
 w.Header().Set("Content-Type", "text/plain")
   var buf bytes.Buffer
 _, err := io.Copy(&buf, req.Body)
   if err != nil {
     log.Fatalf("handler can not read request body: %v", err)
   }
 w.Write(buf.Bytes())
}
```
