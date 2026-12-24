package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
)

// The page that a browser gets while the app is not listening. It reloads with
// a script: a refresh of a URL with a #fragment may only scroll the page. The
// refresh is for browsers without scripts. The style needs the page's own
// <body>, so it does nothing if an app inserts the page into its own.
const (
	unavailableScript = `setTimeout(() => location.reload(), 5000)`
	unavailableStyle  = `body.unavailable{max-width:36rem;margin:20vh auto 0;padding:0 1.5rem;font:1rem/1.5 system-ui,sans-serif;text-align:center}body.unavailable p{white-space:pre-line;overflow-wrap:anywhere}`
)

// unavailableCSP is the whole policy of the page: the gateway's own one is for
// the app's responses.
var unavailableCSP = "default-src 'none'; script-src " + cspHash(unavailableScript) +
	"; style-src " + cspHash(unavailableStyle) + "; base-uri 'none'; form-action 'none'"

func cspHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// unavailablePage returns the page for [Proxy.Unavailable].
func unavailablePage(msg string) []byte {
	if msg == "" {
		msg = "The app is starting."
	}
	return []byte(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>App not answering</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<noscript><meta http-equiv="refresh" content="5"></noscript>
<style>` + unavailableStyle + `</style>
</head>
<body class="unavailable">
<p>` + html.EscapeString(msg) + `</p>
<p>This page reloads by itself.</p>
<script>` + unavailableScript + `</script>
</body>
</html>
`)
}

func serveUnavailablePage(w http.ResponseWriter, page []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Retry-After", "5")
	h.Set("Content-Security-Policy", unavailableCSP)
	w.WriteHeader(http.StatusBadGateway)
	w.Write(page)
}

type navigationKey struct{}

// pageLoad is in the context of a request that loads a page.
type pageLoad struct {
	// gotConn: the transport had a connection to the app for this request, so
	// it may have written to it. No lock: the transport calls GotConn in the
	// goroutine of the handler.
	gotConn bool
}

// markNavigation records whether the client's request loads a page. The error
// handler needs it, but gets the outgoing request, without the headers that
// Connection names.
func markNavigation(r *http.Request) *http.Request {
	if !isNavigation(r) {
		return r
	}
	n := &pageLoad{}
	// A trace that is already there is kept: both are called.
	ctx := httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { n.gotConn = true },
	})
	return r.WithContext(context.WithValue(ctx, navigationKey{}, n))
}

// isNavigation: a browser loads a page, in a tab or a frame. Browsers send
// Sec-Fetch-* only over HTTPS or to localhost, so they may be missing.
func isNavigation(r *http.Request) bool {
	h := r.Header
	if r.Method != http.MethodGet || !strings.Contains(h.Get("Accept"), "text/html") ||
		h.Get("Upgrade") != "" || h.Get("X-Requested-With") != "" {
		return false
	}
	if m := h.Get("Sec-Fetch-Mode"); m != "" && m != "navigate" {
		return false
	}
	switch h.Get("Sec-Fetch-Dest") {
	case "", "document", "iframe", "frame":
		return true
	}
	return false
}

// wantsUnavailablePage: a page load failed because the gateway could not
// connect to the app, and nothing of the request was sent, so a reload repeats
// nothing. The dial error alone does not prove it: when the app dies with the
// request on a kept-alive connection, the transport sends a GET again on a new
// one, and the error is the one of that second try. r is the outgoing request.
func wantsUnavailablePage(r *http.Request, err error) bool {
	n, _ := r.Context().Value(navigationKey{}).(*pageLoad)
	var op *net.OpError
	return n != nil && !n.gotConn && errors.As(err, &op) && op.Op == "dial" &&
		r.Context().Err() == nil // else the client left
}
