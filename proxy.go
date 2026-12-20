package gateway

import (
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// Script is a JavaScript file served by the proxy at <prefix>/__fygoos/<Name>
// and loaded first in every HTML page, before the app's own code.
type Script struct {
	Name string // file name, e.g. "theme.js"
	Code string
}

// Proxy forwards to an app that listens on TCP.
type Proxy struct {
	Target string // app address, e.g. "127.0.0.1:47476"
	Prefix string // gateway prefix, e.g. "/app/qui"

	// StripPrefix forwards paths without the prefix, for apps that have no
	// base URL setting. By default the prefix is kept (and added when a request
	// comes without it, e.g. on the external port), so the app must run with
	// base URL = Prefix.
	StripPrefix bool

	Scripts []Script

	// CSP adds a Content-Security-Policy to the app's responses: CSPReport
	// (report only) or CSPEnforce. Empty or CSPOff: none. See [CSPMode].
	CSP CSPMode

	// CSPExtra adds sources or directives to the policy, e.g.
	// "script-src 'unsafe-eval'" or "worker-src blob:". Sources of a directive
	// that is already in the policy are added to it.
	CSPExtra []string

	// ModifyResponse runs after the gateway's own changes (scripts, policy,
	// cookies). Hook for app specifics.
	ModifyResponse func(*http.Response) error

	// Unavailable is the message shown while the app is not answering.
	Unavailable string

	// HostFromOrigin fixes the Host of socket requests for apps that compare
	// it with the browser's Origin or Referer (CSRF checks, e.g. qBittorrent).
	// FygoOS passes the Host without the port its web UI uses (Host
	// "192.168.1.2" for a page on "192.168.1.2:5666") and no X-Forwarded-Host.
	// When FygoOS sent no X-Forwarded-Host, the Host has no port, and the
	// Origin (or else the Referer) has the same host name with a port, Host
	// and X-Forwarded-Host are set to the Origin's host:port. Other requests
	// are unchanged: an Origin with another host name still fails the app's
	// check. TCP requests are never changed.
	HostFromOrigin bool
}

// Handler returns the proxy handler. It streams responses (SSE) and passes
// WebSocket upgrades.
//
// Client address headers (Forwarded, X-Forwarded-*, X-Real-IP,
// True-Client-IP) are never passed on as the client sent them. On the TCP
// port, X-Forwarded-For and X-Real-IP are set to the peer address,
// X-Forwarded-Proto to http, and X-Trim-* headers (FygoOS identity) are
// removed. On the socket, X-Trim-*, X-Forwarded-For, X-Forwarded-Host,
// X-Forwarded-Proto and X-Real-IP from the FygoOS gateway are kept, and cookies the app sets for "/" are limited to
// the prefix. The Host header is passed as the client sent it.
func (p Proxy) Handler() http.Handler {
	base := strings.TrimSuffix(p.Prefix, "/")
	scripts := map[string]string{}
	var tags []byte
	for _, s := range p.Scripts {
		path := base + "/__fygoos/" + s.Name
		scripts[path] = s.Code
		tags = append(tags, `<script src="`+path+`"></script>`...)
	}
	msg := p.Unavailable
	if msg == "" {
		msg = "The app is starting, try again in a few seconds."
	}
	reportPath := base + "/__fygoos/csp-report"
	var csp *cspPolicy
	switch p.CSP {
	case "", CSPOff:
	case CSPReport, CSPEnforce:
		csp = newCSP(p.CSP, p.CSPExtra, reportPath)
	default:
		panic("gateway: unknown CSP mode " + strconv.Quote(string(p.CSP)))
	}
	rewriteHTML := len(tags) > 0 || csp != nil

	target := &url.URL{Scheme: "http", Host: p.Target}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			forwardHeaders(pr)
			if p.HostFromOrigin && FromSocket(pr.In) {
				hostFromOrigin(pr)
			}
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, msg, http.StatusBadGateway)
		},
		ModifyResponse: func(resp *http.Response) error {
			var hashes []string
			if rewriteHTML && isHTML(resp) {
				b, err := readBody(resp)
				if err != nil {
					return err
				}
				if len(tags) > 0 {
					b = injectTags(b, tags)
				}
				if csp != nil {
					hashes = inlineScriptHashes(b)
				}
				resp.Body = io.NopCloser(bytes.NewReader(b))
				resp.ContentLength = int64(len(b))
				resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
			}
			if csp != nil {
				csp.apply(resp.Header, hashes)
			}
			if base != "" && FromSocket(resp.Request) {
				scopeCookies(resp.Header, base)
			}
			if p.ModifyResponse != nil {
				return p.ModifyResponse(resp)
			}
			return nil
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path != base && !strings.HasPrefix(path, base+"/") {
			path = base + path
		}
		if code, ok := scripts[path]; ok {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			io.WriteString(w, code)
			return
		}
		if csp != nil && path == reportPath {
			csp.report(w, r)
			return
		}
		if p.StripPrefix {
			path = strings.TrimPrefix(path, base)
			if path == "" {
				path = "/"
			}
		}
		r.URL.Path, r.URL.RawPath = path, ""
		// HTML must come uncompressed or gzipped so it can be changed. Pages
		// can be fetched without text/html in Accept (service workers).
		if rewriteHTML {
			if strings.Contains(r.Header.Get("Accept"), "text/html") || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
				r.Header.Del("Accept-Encoding") // the transport decompresses
			} else {
				r.Header.Set("Accept-Encoding", "gzip")
			}
		}
		rp.ServeHTTP(w, r)
	})
}

// clientHeaders carry the client address; never trusted as sent.
var clientHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "True-Client-Ip"}

func forwardHeaders(pr *httputil.ProxyRequest) {
	h := pr.Out.Header
	for _, k := range clientHeaders {
		h.Del(k)
	}
	if FromSocket(pr.In) {
		// From the FygoOS gateway: keep what it set.
		for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip"} {
			if v, ok := pr.In.Header[k]; ok {
				h[k] = v
			}
		}
		return
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-trim-") {
			delete(h, k)
		}
	}
	if ip, _, err := net.SplitHostPort(pr.In.RemoteAddr); err == nil {
		h.Set("X-Forwarded-For", ip)
		h.Set("X-Real-Ip", ip)
	}
	h.Set("X-Forwarded-Proto", "http")
}

// hostFromOrigin: see [Proxy.HostFromOrigin].
func hostFromOrigin(pr *httputil.ProxyRequest) {
	if pr.In.Header.Get("X-Forwarded-Host") != "" || strings.Contains(pr.In.Host, ":") {
		return
	}
	src := pr.In.Header.Get("Origin")
	if src == "" || src == "null" {
		src = pr.In.Header.Get("Referer")
	}
	u, err := url.Parse(src)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Port() == "" ||
		!strings.EqualFold(u.Hostname(), pr.In.Host) {
		return
	}
	pr.Out.Host = u.Host
	pr.Out.Header.Set("X-Forwarded-Host", u.Host)
}

// isHTML: an HTML response with a body, uncompressed or gzipped.
func isHTML(resp *http.Response) bool {
	if resp.Request.Method == http.MethodHead || resp.StatusCode < 200 ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return false
	}
	ce := resp.Header.Get("Content-Encoding")
	return strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") && (ce == "" || ce == "gzip")
}

// readBody reads the response body, gunzipped.
func readBody(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "gzip" {
		return io.ReadAll(resp.Body)
	}
	resp.Header.Del("Content-Encoding")
	zr, err := gzip.NewReader(resp.Body)
	if err == io.EOF {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

func acceptsGzip(ae string) bool {
	for _, e := range strings.Split(ae, ",") {
		name, params, _ := strings.Cut(e, ";")
		if strings.EqualFold(strings.TrimSpace(name), "gzip") {
			return strings.ReplaceAll(params, " ", "") != "q=0"
		}
	}
	return false
}

// injectTags adds tags right after the document's <head> tag (attributes
// allowed). A "<head" that comes after the first <script> or <body> is not
// the document head (e.g. inside a JavaScript string of an HTML fragment), so
// pages without a real head are left unchanged.
func injectTags(b, tags []byte) []byte {
	i := headEnd(asciiLower(b))
	if i < 0 {
		return b
	}
	return append(b[:i:i], append(tags, b[i:]...)...)
}

// headEnd returns the index right after the document's <head ...> tag, or -1.
func headEnd(l []byte) int {
	limit := len(l)
	for _, t := range []string{"<script", "<body"} {
		if j := bytes.Index(l, []byte(t)); j >= 0 && j < limit {
			limit = j
		}
	}
	for off := 0; off < limit; {
		j := bytes.Index(l[off:limit], []byte("<head"))
		if j < 0 {
			return -1
		}
		j += off + len("<head")
		if j < len(l) && (l[j] == '>' || l[j] == ' ' || l[j] == '\t' || l[j] == '\n' || l[j] == '\r') {
			if k := bytes.IndexByte(l[j:], '>'); k >= 0 && j+k < limit {
				return j + k + 1
			}
			return -1
		}
		off = j // e.g. <header>
	}
	return -1
}

// asciiLower lowercases ASCII letters only, so indexes match the original.
func asciiLower(b []byte) []byte {
	l := make([]byte, len(b))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		l[i] = c
	}
	return l
}

// scopeCookies limits cookies set for "/" (or without a path) to the prefix,
// so they are not sent to FygoOS and other apps on the same origin.
func scopeCookies(h http.Header, base string) {
	cs := h["Set-Cookie"]
	for i, c := range cs {
		cs[i] = scopeCookie(c, base)
	}
}

func scopeCookie(c, base string) string {
	parts := strings.Split(c, ";")
	found := false
	for i := 1; i < len(parts); i++ {
		k, v, _ := strings.Cut(parts[i], "=")
		if strings.EqualFold(strings.TrimSpace(k), "path") {
			found = true
			if v = strings.TrimSpace(v); v == "" || v == "/" {
				parts[i] = " Path=" + base
			}
		}
	}
	if !found {
		parts = append(parts, " Path="+base)
	}
	return strings.Join(parts, ";")
}
