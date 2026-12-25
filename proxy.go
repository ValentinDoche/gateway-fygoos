package gateway

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/ValentinDoche/gateway-fygoos/internal/clientaddr"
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

	// HidePrefix keeps the prefix out of the browser's address bar on the TCP
	// port, for an app that runs with base URL = Prefix: a request that comes
	// without the prefix gets an answer without it. Requests with the prefix,
	// and all socket requests, are answered as without this option, except for
	// deleted and repeated cookies (see below). In the answers without the
	// prefix it changes:
	//   - Location and Refresh: paths, and URLs on the request's own host. The
	//     prefix alone becomes "/", except in the answer to "/", where the
	//     browser would loop;
	//   - Set-Cookie: a Path that is exactly the prefix becomes "/", so the
	//     browser sends the cookie to all the ports of the same host name. A
	//     cookie with a Path below the prefix is sent twice, with and without
	//     the prefix;
	//   - HTML pages, except value attributes and the text of a <textarea>
	//     or <option>, and the bodies named by HidePrefixIn.
	//
	// When the app deletes a cookie whose Path is the prefix or below it, as it
	// does to sign out, every answer, with or without the prefix or on the
	// socket, deletes it both with and without the prefix: the browser may have
	// it from either address. A cookie of the same name and Path that another
	// service on the same host name set is deleted too. Nothing is added to a
	// deletion with another Path or none, such as "/".
	//
	// On the socket, only the first cookie of each name is passed to the app:
	// the browser sends the cookie of the prefix first, then the one of the
	// address without the prefix, which can be stale, and some apps keep the
	// last. A request with the prefix on the TCP port is not changed, so a stale
	// cookie can still reach the app there: signing in at the address without
	// the prefix repairs it.
	//
	// URLs in other bodies (API answers) and headers (Link, Content-Location)
	// keep the prefix, which works too, and so does the body of a partial answer
	// (206) or of an event stream.
	//
	// A body to change is read whole before it is sent. The prefix stays in one
	// that is over 16 MiB uncompressed, or over 17 MiB as received if it is
	// gzipped: no more than that is read in memory, and the rest is streamed.
	// This does not bound HTML pages when Scripts or CSP are set: the gateway
	// then reads them whole, whatever their size, with or without this option.
	//
	// If-None-Match and If-Modified-Since are not passed to the app when the
	// path is named by HidePrefixIn or the request accepts text/html, and a
	// changed answer has no ETag, Last-Modified or Accept-Ranges.
	//
	// Handler panics if StripPrefix is also set.
	HidePrefix bool

	// HidePrefixIn names other bodies that HidePrefix changes, for apps that
	// give their base URL to the browser in a script or a JSON file, e.g.
	// "/initialize.json" or "/assets/*.js". The patterns are those of
	// [path.Match], for the request path without the prefix. A script that a
	// page loads with an integrity attribute must not be named here. Range and
	// If-Range are not passed to the app for these paths.
	//
	// Handler panics if HidePrefix is not set, or if a pattern is malformed,
	// does not start with "/" or starts with the prefix.
	HidePrefixIn []string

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

	// Unavailable is the message shown while the app is not answering, with
	// status 502. A browser that loads a page while the gateway cannot connect
	// to the app gets it in an HTML page that reloads by itself every 5
	// seconds; other requests and other errors get it as plain text. Empty: a
	// generic text.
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

	// LoopbackPeerAs is the client address given to the app, in
	// X-Forwarded-For and X-Real-IP, for TCP requests whose peer is a loopback
	// address (or can't be read), e.g. "192.0.2.1". For apps that skip
	// authentication for local clients: other programs on the NAS reach the
	// TCP port from 127.0.0.1. Empty: the peer address is passed as it is.
	// Other TCP peers and socket requests are never changed.
	//
	// Handler panics if it is not an IP address or is a refused one: with a
	// zone, loopback, unspecified, private (RFC 1918, fc00::/7), link-local,
	// site-local, shared (100.64.0.0/10), 0.0.0.0/8, multicast, broadcast, or
	// an IPv6 address that embeds one of these (IPv4-mapped, IPv4-compatible,
	// NAT64 64:ff9b::/96, 6to4). Other reserved or special ranges are not
	// checked: an address of the documentation range 192.0.2.0/24 is the
	// recommended choice. The app gets the canonical form, IPv4 for an
	// IPv4-mapped address.
	LoopbackPeerAs string
}

// Handler returns the proxy handler. It streams responses (SSE) and passes
// WebSocket upgrades. GET and HEAD requests that carry a body are refused with
// 400 and never reach the app.
//
// Forwarded, X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto, X-Real-IP
// and True-Client-IP are never passed on as a TCP client sent them; other
// headers, such as X-Forwarded-Port, are. On the TCP port, X-Forwarded-For and
// X-Real-IP are set to the peer address (see LoopbackPeerAs for loopback
// peers), X-Forwarded-Proto to http, and X-Trim-* headers (FygoOS identity)
// are removed. On the socket, X-Trim-*, X-Forwarded-For, X-Forwarded-Host,
// X-Forwarded-Proto and X-Real-IP from the FygoOS gateway are kept, Forwarded
// and True-Client-IP are removed, and cookies the app sets for "/" are limited
// to the prefix. The Host header is passed as the client sent it, unless
// HostFromOrigin changes it.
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
	page := unavailablePage(p.Unavailable)
	reportPath := base + "/__fygoos/csp-report"
	var csp *cspPolicy
	switch p.CSP {
	case "", CSPOff:
	case CSPReport, CSPEnforce:
		csp = newCSP(p.CSP, p.CSPExtra, reportPath)
	default:
		panic("gateway: unknown CSP mode " + strconv.Quote(string(p.CSP)))
	}
	loopbackAs := ""
	if p.LoopbackPeerAs != "" {
		var err error
		if loopbackAs, err = clientaddr.Parse(p.LoopbackPeerAs); err != nil {
			panic("gateway: LoopbackPeerAs " + strconv.Quote(p.LoopbackPeerAs) + ": " + err.Error())
		}
	}
	rewriteHTML := len(tags) > 0 || csp != nil
	hider := newPrefixHider(p, base)

	target := &url.URL{Scheme: "http", Host: p.Target}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			forwardHeaders(pr, loopbackAs)
			if p.HostFromOrigin && FromSocket(pr.In) {
				hostFromOrigin(pr)
			}
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if wantsUnavailablePage(r, err) {
				serveUnavailablePage(w, page)
				return
			}
			http.Error(w, msg, http.StatusBadGateway)
		},
		ModifyResponse: func(resp *http.Response) error {
			var hashes []string
			hid := hidden(resp.Request)
			if rewriteHTML && isHTML(resp) {
				b, err := readBody(resp)
				if err != nil {
					return err
				}
				if hid != nil {
					b = hider.page(resp, hid, b)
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
			} else if hid != nil {
				if err := hider.body(resp, hid); err != nil {
					return err
				}
			}
			if csp != nil {
				csp.apply(resp.Header, hashes)
			}
			var extra []string
			if hider != nil && hid == nil {
				extra = hider.deletions(resp.Header)
			}
			if base != "" && FromSocket(resp.Request) {
				scopeCookies(resp.Header, base)
			}
			if hid != nil {
				hider.headers(resp, hid)
			} else if hider != nil {
				addDeletions(resp.Header, extra)
			}
			if p.ModifyResponse != nil {
				if err := p.ModifyResponse(resp); err != nil {
					// %v, not %w: a hook's own failed connection is not the app's.
					return fmt.Errorf("ModifyResponse: %v", err)
				}
			}
			return nil
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// -1 (chunked) counts as a body too.
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.ContentLength != 0 {
			w.Header().Set("Connection", "close")
			http.Error(w, "GET and HEAD requests must not have a body.", http.StatusBadRequest)
			return
		}
		path := r.URL.Path
		bare := path != base && !strings.HasPrefix(path, base+"/")
		if bare {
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
		hide := hider != nil && bare && !FromSocket(r)
		if hide {
			r = hider.mark(r, r.URL.Path)
		}
		if hider != nil && FromSocket(r) {
			firstCookies(r.Header)
		}
		r.URL.Path, r.URL.RawPath = path, ""
		// HTML must come uncompressed or gzipped so it can be changed. Pages
		// can be fetched without text/html in Accept (service workers).
		if rewriteHTML || hide {
			if strings.Contains(r.Header.Get("Accept"), "text/html") || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
				r.Header.Del("Accept-Encoding") // the transport decompresses
			} else {
				r.Header.Set("Accept-Encoding", "gzip")
			}
		}
		rp.ServeHTTP(w, markNavigation(r))
	})
}

// clientHeaders carry the client address; never trusted as sent.
var clientHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "True-Client-Ip"}

// forwardHeaders sets the client headers. loopbackAs: see [Proxy.LoopbackPeerAs].
func forwardHeaders(pr *httputil.ProxyRequest, loopbackAs string) {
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
	ip, _, err := net.SplitHostPort(pr.In.RemoteAddr)
	if loopbackAs != "" && (err != nil || maybeLoopback(ip)) {
		// Without these headers the app would see the gateway: 127.0.0.1.
		ip, err = loopbackAs, nil
	}
	if err == nil {
		h.Set("X-Forwarded-For", ip)
		h.Set("X-Real-Ip", ip)
	}
	h.Set("X-Forwarded-Proto", "http")
}

// maybeLoopback: ip is a loopback address, IPv4-mapped or with a zone
// included, or not an address at all. Unmap: older Go versions don't see
// IPv4-mapped loopback addresses as loopback.
func maybeLoopback(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err != nil || a.Unmap().IsLoopback()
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
