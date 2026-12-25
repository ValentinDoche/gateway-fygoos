package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const hidePage = `<html><head><link href="/app/x/a.css"><a href="/app/x">home</a>` +
	`<script>window.X={urlBase:'/app/x',root:"/app/x/"}</script></head></html>`

const hiddenPage = `<html><head><link href="/a.css"><a href="/">home</a>` +
	`<script>window.X={urlBase:'',root:"/"}</script></head></html>`

// hideApp is an app with base URL /app/x. X-Got-* are headers it received.
func hideApp(t *testing.T) string {
	const js = `const u="/app/x/api";`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for _, k := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since", "Accept-Encoding", "Cookie"} {
			if v := r.Header.Get(k); v != "" {
				h.Set("X-Got-"+k, v)
			}
		}
		h.Set("Etag", `"1"`)
		h.Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		h.Set("Accept-Ranges", "bytes")
		h.Set("Date", "Mon, 02 Jan 2006 15:04:05 GMT")
		h.Set("Content-Type", "application/json")
		path := strings.TrimPrefix(r.URL.Path, "/app/x")
		switch path {
		case "/":
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Add("Set-Cookie", "a=1; Path=/app/x; HttpOnly")
			io.WriteString(w, hidePage)
		case "/gzip":
			h.Set("Content-Type", "text/html")
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				io.WriteString(w, hidePage)
				return
			}
			h.Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, hidePage)
			zw.Close()
		case "/initialize.json":
			io.WriteString(w, `{"apiRoot": "/app/x/api/v3", "urlBase": "/app/x"}`)
		case "/assets/a.js":
			h.Set("Content-Type", "application/javascript")
			io.WriteString(w, js)
		case "/part.html":
			h.Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, `"/app/x/a"`)
		case "/login":
			h.Set("Location", "/app/x/?a=/app/x/b")
			w.WriteHeader(http.StatusFound)
		case "/file":
			h.Set("Content-Type", "application/octet-stream")
			http.ServeContent(w, r, "", time.Time{}, strings.NewReader("0123456789"))
		default:
			io.WriteString(w, `{"poster": "/app/x/p.jpg"}`)
		}
	}))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

func hideProxy(target string) Proxy {
	return Proxy{Target: target, Prefix: "/app/x", HidePrefix: true, HidePrefixIn: []string{"/initialize.json", "/assets/*.js"}}
}

func hideGet(path string, headers ...string) *http.Request {
	r := httptest.NewRequest("GET", "http://nas:8989"+path, nil)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	return r
}

// Answers with the prefix, and those of the socket, are the same as without the
// option, as long as the app deletes no cookie and, on the socket, the request
// has no repeated cookie name (see TestHidePrefixFirstCookie).
func TestHidePrefixUnchanged(t *testing.T) {
	target := hideApp(t)
	for _, extras := range []bool{false, true} {
		on, off := hideProxy(target), Proxy{Target: target, Prefix: "/app/x"}
		if extras {
			on.CSP, off.CSP = CSPEnforce, CSPEnforce
			on.Scripts = []Script{{Name: "a.js", Code: "1"}}
			off.Scripts = on.Scripts
		}
		hOn, hOff := on.Handler(), off.Handler()
		same := func(name string, a, b *http.Request) {
			t.Helper()
			ra, rb := do(hOn, a), do(hOff, b)
			if ba, bb := body(t, ra), body(t, rb); ra.StatusCode != rb.StatusCode || !reflect.DeepEqual(ra.Header, rb.Header) || ba != bb {
				t.Errorf("%s (extras %v): %d %v %q, without the option %d %v %q", name, extras, ra.StatusCode, ra.Header, ba, rb.StatusCode, rb.Header, bb)
			}
		}
		for _, path := range []string{"/", "/gzip", "/initialize.json", "/assets/a.js", "/login", "/file", "/api"} {
			for _, accept := range []string{"*/*", "text/html"} {
				h := []string{"Accept", accept, "Accept-Encoding", "gzip, br", "Range", "bytes=2-4", "If-None-Match", `"0"`, "Cookie", "a=1;A=2;  b=3"}
				same("prefix "+path, hideGet("/app/x"+path, h...), hideGet("/app/x"+path, h...))
				same("socket "+path, onSocket(hideGet("/app/x"+path, h...)), onSocket(hideGet("/app/x"+path, h...)))
				same("socket, no prefix "+path, onSocket(hideGet(path, h...)), onSocket(hideGet(path, h...)))
			}
		}
	}
}

func TestFirstCookies(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{"s=window; s=short"}, []string{"s=window"}},
		{[]string{"s=short; s=window"}, []string{"s=short"}},
		{[]string{"s=1; a=1; s=2; b=2; s=3"}, []string{"s=1; a=1; b=2"}},
		{[]string{"s=1; s=1"}, []string{"s=1"}},
		{[]string{"s=1; a=1", "s=2; b=2", "c=3; a=4"}, []string{"s=1; a=1", "b=2", "c=3"}},
		{[]string{"s=1", "s=2", "a=1"}, []string{"s=1", "a=1"}},
		{[]string{"s=1", "s=2;"}, []string{"s=1"}},
		{[]string{`s="a b"==;a=%20,x ;  b=;s=2;c = 1 `}, []string{`s="a b"==;a=%20,x ;  b=;c = 1`}},
		{[]string{"s =1;s=2;\ts=3"}, []string{"s =1"}},
		{[]string{"x; x; =1; =2; ; s=1; s=2; x"}, []string{"x; x; =1; =2; ; s=1; x"}},
		// No repeated name: nothing changes.
		{[]string{"S=1; s=2"}, []string{"S=1; s=2"}},
		{[]string{" a=1;b=2 ;  c;; =; ", "", "d=1;"}, []string{" a=1;b=2 ;  c;; =; ", "", "d=1;"}},
	} {
		h := http.Header{"Other": {"s=1; s=1"}}
		want := h.Clone()
		if c.in != nil {
			h["Cookie"], want["Cookie"] = append([]string{}, c.in...), c.want
		}
		firstCookies(h)
		if !reflect.DeepEqual(h, want) {
			t.Errorf("%q: got %q, want %q", c.in, h["Cookie"], c.want)
		}
	}
}

// The app gets the Cookie lines as sent, except on the socket with the option.
func TestHidePrefixFirstCookie(t *testing.T) {
	var got []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header["Cookie"] }))
	defer s.Close()
	target := strings.TrimPrefix(s.URL, "http://")
	on, off := hideProxy(target).Handler(), Proxy{Target: target, Prefix: "/app/x"}.Handler()
	twice, once := []string{"s=1; a=1;s=2", "s=3; b=1"}, []string{"s=1;a=1", "S=2; x"}
	for _, c := range []struct {
		name     string
		h        http.Handler
		path     string
		socket   bool
		in, want []string
	}{
		{"socket", on, "/app/x/a", true, twice, []string{"s=1; a=1", "b=1"}},
		{"socket, no prefix", on, "/a", true, twice, []string{"s=1; a=1", "b=1"}},
		{"socket, no repeat", on, "/app/x/a", true, once, once},
		{"port", on, "/a", false, twice, twice},
		{"port, prefix", on, "/app/x/a", false, twice, twice},
		{"option off, socket", off, "/app/x/a", true, twice, twice},
		{"option off, port", off, "/a", false, twice, twice},
	} {
		r := hideGet(c.path)
		r.Header["Cookie"] = append([]string{}, c.in...)
		if c.socket {
			r = onSocket(r)
		}
		do(c.h, r)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// A WebSocket upgrade gets the same cookies as any other request.
func TestHidePrefixFirstCookieUpgrade(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Got: %s\r\n\r\n", strings.Join(r.Header["Cookie"], "|"))
		buf.Flush()
	}))
	defer s.Close()
	h := hideProxy(strings.TrimPrefix(s.URL, "http://")).Handler()
	for _, c := range []struct {
		socket bool
		want   string
	}{{true, "s=1; a=1"}, {false, "s=1; s=2; a=1"}} {
		g := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.socket {
				r = onSocket(r)
			}
			h.ServeHTTP(w, r)
		}))
		conn, err := net.Dial("tcp", g.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(conn, "GET /app/x/ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: s=1; s=2; a=1\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.Header.Get("X-Got"); resp.StatusCode != http.StatusSwitchingProtocols || got != c.want {
			t.Errorf("socket %v: %d, cookies %q, want %q", c.socket, resp.StatusCode, got, c.want)
		}
		conn.Close()
		g.Close()
	}
}

// The window and the short address each keep their session, with an app that
// keeps the last cookie of a name.
func TestHidePrefixTwoSessions(t *testing.T) {
	valid := map[string]bool{}
	n := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := ""
		for _, c := range r.Cookies() {
			if c.Name == "s" {
				session = c.Value
			}
		}
		switch r.URL.Path {
		case "/app/x/login":
			n++
			session = fmt.Sprint(n)
			valid[session] = true
			w.Header().Set("Set-Cookie", "s="+session+"; Path=/app/x")
		case "/app/x/logout":
			delete(valid, session)
			w.Header().Set("Set-Cookie", "s=; Path=/app/x; Max-Age=0")
		default:
			if !valid[session] {
				w.WriteHeader(http.StatusUnauthorized)
			}
		}
	}))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", HidePrefix: true}.Handler()

	// setup signs in at both addresses, in this order. After the sign in at the
	// stale one, the app forgets all its sessions, but the browser keeps the
	// cookies: with stale first, only that one is stale, else both are.
	setup := func(first, second, stale string) (visit func(address, path string) int, cookies func() int) {
		t.Helper()
		jar, _ := cookiejar.New(nil) // like browsers: no port, longest path first
		visit = func(address, path string) int {
			prefix := ""
			if address == "window" {
				prefix = "/app/x"
			}
			r := hideGet(prefix + path)
			for _, c := range jar.Cookies(r.URL) {
				r.AddCookie(c)
			}
			if address == "window" {
				r = onSocket(r)
			}
			resp := do(h, r)
			jar.SetCookies(r.URL, resp.Cookies())
			return resp.StatusCode
		}
		cookies = func() int { return len(jar.Cookies(hideGet("/app/x/a").URL)) }
		clear(valid)
		for _, address := range []string{first, second} {
			visit(address, "/login")
			if address == stale {
				clear(valid)
			}
		}
		if cookies() != 2 {
			t.Fatalf("%d cookies, want 2", cookies())
		}
		return visit, cookies
	}
	expect := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %d, want %d", what, got, want)
		}
	}

	visit, _ := setup("short", "window", "short")
	expect("stale short cookie, valid window cookie: window", visit("window", "/a"), 200)

	visit, cookies := setup("window", "short", "short")
	expect("both stale: window", visit("window", "/a"), 401)
	visit("window", "/login")
	expect("both stale, sign in in the window: window", visit("window", "/a"), 200)
	expect("both stale, sign in in the window: short", visit("short", "/a"), 401)
	visit("window", "/logout")
	expect("sign out in the window: cookies", cookies(), 0)
	expect("sign out in the window: window", visit("window", "/a"), 401)

	visit, cookies = setup("window", "short", "window")
	expect("stale window cookie, valid short cookie: short", visit("short", "/a"), 200)
	expect("stale window cookie, valid short cookie: window", visit("window", "/a"), 401)
	visit("window", "/login")
	expect("stale window cookie, sign in in the window: window", visit("window", "/a"), 200)
	expect("stale window cookie, sign in in the window: short", visit("short", "/a"), 200)
	visit("short", "/logout")
	expect("sign out at the short address: cookies", cookies(), 0)
	expect("sign out at the short address: window", visit("window", "/a"), 401)
	expect("sign out at the short address: short", visit("short", "/a"), 401)
}

func TestHidePrefixBodies(t *testing.T) {
	h := hideProxy(hideApp(t)).Handler()
	for _, c := range []struct{ path, accept, want string }{
		{"/", "text/html", hiddenPage},
		{"/", "*/*", hiddenPage},
		{"/gzip", "text/html", hiddenPage},
		{"/gzip", "*/*", hiddenPage},
		{"/initialize.json", "*/*", `{"apiRoot": "/api/v3", "urlBase": ""}`},
		{"/assets/a.js", "*/*", `const u="/api";`},
	} {
		r := hideGet(c.path, "Accept", c.accept, "Accept-Encoding", "gzip, br", "Range", "bytes=0-1", "If-Range", `"1"`,
			"If-None-Match", `"1"`, "If-Modified-Since", "Mon, 02 Jan 2006 15:04:05 GMT")
		resp := do(h, r)
		b := body(t, resp)
		if resp.StatusCode != 200 || b != c.want {
			t.Errorf("%s (%s): %d %q, want %q", c.path, c.accept, resp.StatusCode, b, c.want)
		}
		if n := resp.Header.Get("Content-Length"); n != fmt.Sprint(len(c.want)) {
			t.Errorf("%s: Content-Length %s, body %d", c.path, n, len(c.want))
		}
		for _, k := range []string{"Etag", "Last-Modified", "Accept-Ranges", "Content-Encoding"} {
			if v := resp.Header.Get(k); v != "" {
				t.Errorf("%s: %s = %q", c.path, k, v)
			}
		}
		named := strings.Contains(c.path, ".")
		for k, dropped := range map[string]bool{"Range": named, "If-Range": named,
			"If-None-Match": named || c.accept == "text/html", "If-Modified-Since": named || c.accept == "text/html"} {
			if got := resp.Header.Get("X-Got-" + k); (got == "") != dropped {
				t.Errorf("%s (%s): the app got %s %q, want dropped = %v", c.path, c.accept, k, got, dropped)
			}
		}
		if v := resp.Header.Get("X-Got-Accept-Encoding"); v != "" && v != "gzip" {
			t.Errorf("%s: the app got Accept-Encoding %q", c.path, v)
		}
	}

	r := hideGet("/initialize.json")
	r.Method = "HEAD"
	if resp := do(h, r); resp.Header.Get("Content-Length") != "" || resp.Header.Get("Etag") != "" {
		t.Errorf("HEAD: %v", resp.Header)
	}
	for method, want := range map[string]string{"HEAD": "", "POST": "x"} {
		r := hideGet("/initialize.json", "Range", "x", "If-Range", "x", "If-None-Match", "x", "If-Modified-Since", "x", "Accept", "text/html")
		r.Method = method
		resp := do(h, r)
		for _, k := range []string{"Range", "If-Range", "If-None-Match", "If-Modified-Since"} {
			if got := resp.Header.Get("X-Got-" + k); got != want {
				t.Errorf("%s: the app got %s %q, want %q", method, k, got, want)
			}
		}
	}
	if b := body(t, do(h, hideGet("/part.html"))); b != `"/app/x/a"` {
		t.Errorf("partial page changed: %q", b)
	}
}

func TestHidePrefixUntouched(t *testing.T) {
	h := hideProxy(hideApp(t)).Handler()
	resp := do(h, hideGet("/api/v3", "If-None-Match", `"1"`))
	if b := body(t, resp); b != `{"poster": "/app/x/p.jpg"}` || resp.Header.Get("Etag") != `"1"` || resp.Header.Get("X-Got-If-None-Match") != `"1"` {
		t.Errorf("API answer: %q %v", b, resp.Header)
	}
	resp = do(h, hideGet("/file", "Range", "bytes=2-4"))
	if b := body(t, resp); resp.StatusCode != http.StatusPartialContent || b != "234" || resp.Header.Get("Content-Range") != "bytes 2-4/10" {
		t.Errorf("range: %d %q %v", resp.StatusCode, b, resp.Header)
	}
}

func TestHidePrefixCSP(t *testing.T) {
	p := hideProxy(hideApp(t))
	p.CSP = CSPEnforce
	p.Scripts = []Script{{Name: "a.js", Code: "code"}}
	h := p.Handler()
	resp := do(h, hideGet("/", "Accept", "text/html"))
	const tag = `<script src="/app/x/__fygoos/a.js"></script>`
	b := body(t, resp)
	if want := strings.Replace(hiddenPage, "<head>", "<head>"+tag, 1); b != want {
		t.Errorf("page = %q, want %q", b, want)
	}
	policy := resp.Header.Get("Content-Security-Policy")
	hash := cspHash(`window.X={urlBase:'',root:"/"}`)
	if !strings.Contains(policy, "script-src 'self' "+hash+";") || !strings.Contains(policy, "report-uri /app/x/__fygoos/csp-report") {
		t.Errorf("policy = %q, want hash %s", policy, hash)
	}
	if got := body(t, do(h, hideGet("/app/x/__fygoos/a.js"))); got != "code" {
		t.Errorf("injected script = %q", got)
	}
	if got := resp.Header.Get("Set-Cookie"); got != "a=1; Path=/; HttpOnly" {
		t.Errorf("cookie = %q", got)
	}
}

func TestHidePrefixLocation(t *testing.T) {
	x := newPrefixHider(Proxy{HidePrefix: true}, "/app/x")
	for _, c := range []struct{ path, in, want string }{
		{"/a", "/app/x/login?returnUrl=%2Fapp%2Fx%2F#f", "/login?returnUrl=%2Fapp%2Fx%2F#f"},
		{"/a", "/app/x/?next=/app/x/b", "/?next=/app/x/b"},
		{"/a", "/app/x", "/"},
		{"/a", "/app/x?a=1", "/?a=1"},
		{"/a", "/app/x#f", "/#f"},
		{"/a", "/app/x/", "/"},
		{"/a", "/app/xy/a", "/app/xy/a"},
		{"/a", "/other/app/x/a", "/other/app/x/a"},
		{"/a", "a/b", "a/b"},
		{"/a", "", ""},
		// Same host.
		{"/a", "http://nas:8989/app/x/a", "http://nas:8989/a"},
		{"/a", "HTTPS://NAS:8989/app/x", "HTTPS://NAS:8989/"},
		{"/a", "//nas:8989/app/x/a", "//nas:8989/a"},
		// Other hosts.
		{"/a", "http://nas/app/x/a", "http://nas/app/x/a"},
		{"/a", "http://idp.example/app/x/a", "http://idp.example/app/x/a"},
		{"/a", "http://nas:8989@idp.example/app/x/a", "http://nas:8989@idp.example/app/x/a"},
		{"/a", "//idp.example/app/x/a", "//idp.example/app/x/a"},
		{"/a", "http://nas:8989", "http://nas:8989"},
		// Would become another host.
		{"/a", "/app/x//host", "/app/x//host"},
		{"/a", `/app/x/\host`, `/app/x/\host`},
		{"/a", "/app/x/\t/host", "/app/x/\t/host"},
		{"/a", "/app/x/\n/host", "/app/x/\n/host"},
		{"/a", "/app/x/\r\\host", "/app/x/\r\\host"},
		{"/a", "http://nas:8989/app/x//host", "http://nas:8989/app/x//host"},
		{"/a", "/app/x/%2Fhost", "/%2Fhost"},
		// Would loop: the app redirects /app/x/ to /app/x.
		{"/", "/app/x", "/app/x"},
		{"", "/app/x", "/app/x"},
		{"/", "http://nas:8989/app/x?a", "http://nas:8989/app/x?a"},
		{"/", "/app/x/login", "/login"},
	} {
		if got := x.location(c.in, "nas:8989", c.path); got != c.want {
			t.Errorf("on %s, %q: got %q, want %q", c.path, c.in, got, c.want)
		}
	}
	resp := do(hideProxy(hideApp(t)).Handler(), hideGet("/login"))
	if got := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || got != "/?a=/app/x/b" {
		t.Errorf("redirect: %d %q", resp.StatusCode, got)
	}
}

func TestHidePrefixCookies(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Set-Cookie"] = []string{"a=/app/x; path=/app/x; HttpOnly", "b=1; Path=/app/x/", "c=1; Path=/app/x/signin; Secure",
			"d=1", "e=1; Path=/", "f=1; Path=/app/xy", "path=/app/x",
			"g=; Path=/app/x/api/auth/; Max-Age=0", "h=; Path=/app/x; Max-Age=0", "i=; Path=/; Max-Age=0"}
	}))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x/", HidePrefix: true}.Handler()
	want := []string{"a=/app/x; Path=/; HttpOnly", "b=1; Path=/", "c=1; Path=/app/x/signin; Secure", "c=1; Path=/signin; Secure",
		"d=1", "e=1; Path=/", "f=1; Path=/app/xy", "path=/app/x"}
	want = append(want, "g=; Path=/app/x/api/auth/; Max-Age=0", "g=; Path=/api/auth/; Max-Age=0",
		"h=; Path=/app/x; Max-Age=0", "h=; Path=/; Max-Age=0", "i=; Path=/; Max-Age=0")
	if got := do(h, hideGet("/")).Header["Set-Cookie"]; !reflect.DeepEqual(got, want) {
		t.Errorf("cookies = %q, want %q", got, want)
	}
}

func TestDeletesCookie(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)
	for c, want := range map[string]bool{
		"a=; Max-Age=0": true, "a=;max-age = -1": true, "a=; Max-Age=00": true, "a=1; Max-Age=60": false,
		"a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT": true, "a=; expires=Thu, 1 Jan 1970 00:00:00 GMT": true,
		"a=; Expires=Thu, 01-Jan-1970 00:00:00 GMT": true, "a=; Expires=Thursday, 01-Jan-70 00:00:00 GMT": true,
		"a=1; Expires=" + future: false, "a=1; Expires=never": false, "a=1; Expires=0": false,
		// Max-Age wins, then the last one.
		"a=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT": false, "a=; Max-Age=0; Expires=" + future: true,
		"a=; Max-Age=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT": true, "a=; Max-Age=60; Max-Age=0": true,
		"a=1; Max-Age=": false, "a=1; Max-Age=-": false, "a=1": false, "a=": false, "": false, "Max-Age=0": false, "a=1; Path=/app/x": false,
	} {
		if got := deletesCookie(c); got != want {
			t.Errorf("%q: got %v, want %v", c, got, want)
		}
	}
}

func TestHidePrefixDeletions(t *testing.T) {
	const old = "Expires=Thu, 01 Jan 1970 00:00:00 GMT"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Set-Cookie"] = []string{"a=; Path=/app/x; Domain=nas; Max-Age=0", "b=; " + old + "; path=/app/x/", "c=; Path=/app/x/api; Max-Age=0",
			"d=1; Path=/app/x", "e=1; Path=/app/x/api", "f=; Path=/app/xy; Max-Age=0", "g=; Path=/; Max-Age=0"}
	}))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", HidePrefix: true}.Handler()
	want := []string{"a=; Path=/app/x; Domain=nas; Max-Age=0", "a=; Path=/; Domain=nas; Max-Age=0",
		"b=; " + old + "; path=/app/x/", "b=; " + old + "; Path=/", "c=; Path=/app/x/api; Max-Age=0", "c=; Path=/api; Max-Age=0",
		"d=1; Path=/app/x", "e=1; Path=/app/x/api", "f=; Path=/app/xy; Max-Age=0"}
	for name, c := range map[string]struct {
		r    *http.Request
		last []string
	}{
		"prefix": {hideGet("/app/x/"), []string{"g=; Path=/; Max-Age=0"}},
		"socket": {onSocket(hideGet("/app/x/")), []string{"g=; Path=/app/x; Max-Age=0"}},
	} {
		if got, want := do(h, c.r).Header["Set-Cookie"], append(want[:len(want):len(want)], c.last...); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// A deletion that the app does not send for the prefix must not reach the
// cookies of FygoOS: same answer as without the option.
func TestHidePrefixOtherDeletions(t *testing.T) {
	var cookie string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", cookie)
	}))
	defer s.Close()
	p := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x"}
	off := p.Handler()
	p.HidePrefix = true
	on := p.Handler()
	for _, cookie = range []string{"token=; Path=/; Max-Age=0", "token=; Max-Age=0", "token=; Path=; Max-Age=0", "token=; Path=/other; Max-Age=0",
		"token=; Path=/app/xy; Max-Age=0", "token=; Path=/app/x; Path=/; Max-Age=0"} {
		for name, r := range map[string]*http.Request{
			"socket": onSocket(hideGet("/app/x/")), "prefix": hideGet("/app/x/"), "short": hideGet("/"),
		} {
			got, want := do(on, r.Clone(r.Context())).Header["Set-Cookie"], do(off, r).Header["Set-Cookie"]
			if len(got) != 1 || !reflect.DeepEqual(got, want) {
				t.Errorf("%s, %q: got %q, without the option %q", name, cookie, got, want)
			}
		}
	}
	cookie = "token=; Path=/; Max-Age=0"
	if got := do(on, onSocket(hideGet("/app/x/"))).Header["Set-Cookie"]; !reflect.DeepEqual(got, []string{"token=; Path=/app/x; Max-Age=0"}) {
		t.Errorf("socket: %q", got)
	}
}

// Sign in on one address and out on another: the browser must have no session
// left on the address where the user signed out, nor where they signed in.
func TestHidePrefixSignOut(t *testing.T) {
	for _, path := range []string{"/app/x", "/app/x/", "/app/x/api", "/"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/app/x/login":
				w.Header().Set("Set-Cookie", "s=ok; Path="+path)
			case "/app/x/logout":
				w.Header().Set("Set-Cookie", "s=; Path="+path+"; Max-Age=0")
			}
			w.Header().Set("X-Session", r.Header.Get("Cookie"))
		}))
		h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", HidePrefix: true}.Handler()
		type address struct {
			prefix string
			socket bool
		}
		all := map[string]address{"short": {"", false}, "prefix": {"/app/x", false}, "window": {"/app/x", true}}
		for in, from := range all {
			for out, to := range all {
				if path == "/" && (in == "window") != (out == "window") {
					continue // two cookies, as without the option: scopeCookies limits the window's
				}
				jar, _ := cookiejar.New(nil) // like browsers, it ignores the port
				visit := func(a address, path string) string {
					r := hideGet(a.prefix + path)
					for _, c := range jar.Cookies(r.URL) {
						r.AddCookie(c)
					}
					if a.socket {
						r = onSocket(r)
					}
					resp := do(h, r)
					jar.SetCookies(r.URL, resp.Cookies())
					return resp.Header.Get("X-Session")
				}
				visit(from, "/login")
				if got := visit(from, "/api/a"); got != "s=ok" {
					t.Errorf("path %s, in on %s: session %q", path, in, got)
				}
				visit(to, "/logout")
				for name, a := range all {
					if got := visit(a, "/api/a"); got != "" {
						t.Errorf("path %s, in on %s, out on %s: session %q left on %s", path, in, out, got, name)
					}
				}
			}
		}
		s.Close()
	}
}

func TestHidePrefixRemove(t *testing.T) {
	x := newPrefixHider(Proxy{HidePrefix: true}, "/app/x")
	for _, c := range []struct{ in, script, page string }{ // page empty: same as script
		{`"/app/x"`, `""`, ""},
		{`'/app/x/'`, `'/'`, ""},
		{"`/app/x/${a}`", "`/${a}`", ""},
		{`"/app/x?a" "/app/x#a"`, `"/?a" "/#a"`, ""},
		{`"\/app\/x" "\/app\/x\/a" "\/app\/x?a"`, `"" "\/a" "\/?a"`, ""},
		{`"{\"b\":\"/app/x\",\"c\":\"/app/x/a\"}"`, `"{\"b\":\"\",\"c\":\"/a\"}"`, ""},
		{`&quot;/app/x&quot; &#39;/app/x/a&#39;`, `&quot;&quot; &#39;/a&#39;`, ""},
		{`url(/app/x/a.png)`, `url(/a.png)`, ""},
		{`<a class="b" HREF = "/app/x">`, `<a class="b" HREF = "">`, `<a class="b" HREF = "/">`},
		{`<script>var href="/app/x"`, `<script>var href=""`, ""},
		{`<p data-base="/app/x">`, `<p data-base="">`, ""},
		{`<a title="a>b" href="/app/x">`, `<a title="a>b" href="">`, `<a title="a>b" href="/">`},
		{`<form action='/app/x'><button formaction="/app/x"><img src="/app/x">`,
			`<form action=''><button formaction=""><img src="">`, `<form action='/'><button formaction="/"><img src="/">`},
		{`<a href=/app/x/a>`, `<a href=/a>`, ""},
		{`<input name="b" VALUE = "/app/x"><option value=/app/x/a><a href="/app/x/a">`,
			`<input name="b" VALUE = ""><option value=/a><a href="/a">`, `<input name="b" VALUE = "/app/x"><option value=/app/x/a><a href="/a">`},
		{`<textarea a="/app/x/a">"/app/x" </textareas></TextArea >"/app/x/a"`,
			`<textarea a="/a">"" </textareas></TextArea >"/a"`, `<textarea a="/a">"/app/x" </textareas></TextArea >"/a"`},
		{`<!-- <textarea> --><script>if (a<b) x="/app/x"</script><a b = c href="/app/x">`,
			`<!-- <textarea> --><script>if (a<b) x=""</script><a b = c href="">`, `<!-- <textarea> --><script>if (a<b) x=""</script><a b = c href="/">`},
		{strings.Repeat("a", 2000) + `<a href="/app/x">`, strings.Repeat("a", 2000) + `<a href="">`, strings.Repeat("a", 2000) + `<a href="/">`},
		{`<a ` + strings.Repeat("b ", 1000) + `href="/app/x">`, `<a ` + strings.Repeat("b ", 1000) + `href="">`, `<a ` + strings.Repeat("b ", 1000) + `href="/">`},
		{`<object data="\/app\/x\/host"><a xlink:href="\/app\/x\/host"><img srcset="\/app\/x\/host 2x"><meta content="0;url=\/app\/x\/host">`,
			`<object data="\/host"><a xlink:href="\/host"><img srcset="\/host 2x"><meta content="0;url=\/host">`,
			`<object data="\/app\/x\/host"><a xlink:href="\/app\/x\/host"><img srcset="\/app\/x\/host 2x"><meta content="0;url=\/app\/x\/host">`},
		{`<a onclick="f('\/app\/x\/a')"><script>f("\/app\/x\/a")</script>`, `<a onclick="f('\/a')"><script>f("\/a")</script>`, ""},
		{`<meta http-equiv="refresh" content="0;url='/app/x'"><meta content="0;url=/app/x"><meta content="0;url=/app/x/a">`,
			`<meta http-equiv="refresh" content="0;url=''"><meta content="0;url=/app/x"><meta content="0;url=/a">`,
			`<meta http-equiv="refresh" content="0;url='/'"><meta content="0;url=/app/x"><meta content="0;url=/a">`},
		{`<meta name="base-url" content="/app/x"><meta content = '/app/x'><meta content="0;url=&quot;/app/x&quot;">`,
			`<meta name="base-url" content=""><meta content = ''><meta content="0;url=&quot;&quot;">`,
			`<meta name="base-url" content=""><meta content = ''><meta content="0;url=&quot;/&quot;">`},
		{`<select><option a="/app/x/a">/app/x/a < b<option>/app/x/a</option> /app/x/a</select> /app/x/a`,
			`<select><option a="/a">/a < b<option>/a</option> /a</select> /a`,
			`<select><option a="/a">/app/x/a < b<option>/app/x/a</option> /a</select> /a`},
		{`<a href="\/app\/x\/a">`, `<a href="\/a">`, `<a href="\/app\/x\/a">`},
		{`a < b "/app/x/a" <b x <!DOCTYPE a><!-- "/app/x/a"`, `a < b "/a" <b x <!DOCTYPE a><!-- "/a"`, ""},
		{`<a-very-long-element-name href='/app/x'><a href="/app/x/a`, `<a-very-long-element-name href=''><a href="/a`, `<a-very-long-element-name href='/'><a href="/a`},
		{`<title>"/app/x/a"`, `<title>"/a"`, ""},
	} {
		if got := string(x.remove([]byte(c.in), false)); got != c.script {
			t.Errorf("script %q: got %q, want %q", c.in, got, c.script)
		}
		if c.page == "" {
			c.page = c.script
		}
		if got := string(x.remove([]byte(c.in), true)); got != c.page {
			t.Errorf("page %q: got %q, want %q", c.in, got, c.page)
		}
	}
	for _, in := range []string{
		"", "none", `"/app/xy"`, `"/app/x-y/a"`, `"/app"`, `"/app/`, `"/app/x`,
		`"/other/app/x/a"`, `"http://nas/app/x/a"`, `"//app/x/a"`, `"~/app/x/a"`,
		`"/app/x//host"`, `"/app/x/\host"`, `"\/app\/x\/\/host"`, "'/app/x/\t/host'", `"/app/x/&#47;host"`,
		`"\\/app/x/a"`, `"\\\/app\\\/x\\\/a"`, `"\u002Fapp\u002Fx"`, `"%2Fapp%2Fx%2Fa"`,
		"\"/\t/app/x/host\"", "\"/\n/app/x/host\"", "\"/\r/app/x/host\"", `"https:/app/x/host"`, `"&#47;/app/x/host"`, `"&sol;/app/x/host"`,
		"\"/app/x/\t&#47;host\"", "\"/app/x\t/a\"", `"é/app/x/a"`,
		`p.match(/app\/x/)`, `p.match(/^\/app\/x/)`, `p.match(/\/app\/x/)`, `"\/app/x/a"`, `"\/app\/x/a"`, `"/app/x\/a"`,
		`"/app/x\"`, `\"/app/x"`, `"/app/x'`, `<a href="/app/x\">`,
		`"</app/x/script>"`, `"base /app/x"`, `<a href=/app/x>`, `/app/x is the base`,
	} {
		for _, page := range []bool{false, true} {
			if got := string(x.remove([]byte(in), page)); got != in {
				t.Errorf("%q: got %q, want no change", in, got)
			}
		}
	}
}

// The host that a browser reads in a link must never change.
func TestHidePrefixKeepsHost(t *testing.T) {
	host := func(s string) string {
		s = strings.NewReplacer("\t", "", "\r", "", "\n", "", `\`, "/").Replace(strings.Trim(s, " \t\r\n"))
		if rest, ok := strings.CutPrefix(s, "https:"); ok {
			s = "//" + strings.TrimLeft(rest, "/")
		}
		if !strings.HasPrefix(s, "//") {
			return ""
		}
		s = strings.TrimLeft(s, "/")
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		return s
	}
	x := newPrefixHider(Proxy{HidePrefix: true}, "/app/x")
	changed := 0
	var try func(s string, depth int)
	try = func(s string, depth int) {
		if got := x.location(s, "nas", "/a"); host(got) != host(s) {
			t.Errorf("Location %q: got %q", s, got)
		}
		if got := x.refresh("0;url="+s, "nas", "/a"); host(strings.TrimPrefix(got, "0;url=")) != host(s) {
			t.Errorf("Refresh %q: got %q", s, got)
		}
		page := string(x.remove([]byte(`<a href="`+s+`">`), true))
		if got := strings.TrimSuffix(strings.TrimPrefix(page, `<a href="`), `">`); got != s {
			changed++
			if host(got) != host(s) {
				t.Errorf("link %q: got %q", s, got)
			}
		}
		if depth > 0 {
			for _, p := range []string{"/", `\`, "\t", "\n", " ", ".", "/app/x", "host", "?", ":", "https:"} {
				try(s+p, depth-1)
			}
		}
	}
	try("", 5)
	if changed == 0 {
		t.Error("no link changed")
	}
}

func TestHidePrefixRefresh(t *testing.T) {
	x := newPrefixHider(Proxy{HidePrefix: true}, "/app/x")
	for _, c := range []struct{ in, want string }{
		{"0; url=/app/x/login", "0; url=/login"},
		{"5;URL = '/app/x/a;b'", "5;URL = '/a;b'"},
		{`0, "/app/x"; c`, `0, "/"; c`},
		{"0; /app/x/a", "0; /a"},
		{"0; url=http://nas/app/x/a", "0; url=http://nas/a"},
		{"0; url=http://other/app/x/a", "0; url=http://other/app/x/a"},
		{"0; url=/app/x//host", "0; url=/app/x//host"},
		{"0; url/app/x/a", "0; url/app/x/a"},
		{"0; url=", "0; url="}, {"0;", "0;"}, {"5", "5"}, {"", ""},
	} {
		if got := x.refresh(c.in, "nas", "/a"); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
	if got := x.refresh("0; url=/app/x", "nas", "/"); got != "0; url=/app/x" {
		t.Errorf("loop: %q", got)
	}
}

// Answers that keep their body and validators, and an empty gzipped page.
func TestHidePrefixOtherAnswers(t *testing.T) {
	const page = `<a href="/app/x/a">`
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Etag", `"1"`)
		w.Header().Set("Refresh", "0; url=/app/x/login")
		switch strings.TrimPrefix(r.URL.Path, "/app/x") {
		case "/304", "/304.js":
			w.WriteHeader(http.StatusNotModified)
		case "/br":
			w.Header().Set("Content-Encoding", "br")
			io.WriteString(w, page)
		case "/empty":
			w.Header().Set("Content-Encoding", "gzip")
		case "/cut":
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, "not gzip at all")
		}
	}))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", HidePrefix: true, HidePrefixIn: []string{"/*.js"}}.Handler()
	for _, c := range []struct {
		path   string
		status int
		body   string
		etag   string
	}{
		{"/304", 304, "", `"1"`}, {"/304.js", 304, "", `"1"`}, {"/br", 200, page, `"1"`}, {"/empty", 200, "", ""}, {"/cut", 502, "", ""},
	} {
		resp := do(h, hideGet(c.path, "Accept-Encoding", "gzip, br"))
		b := body(t, resp)
		if resp.StatusCode != c.status || (c.status != 502 && b != c.body) || resp.Header.Get("Etag") != c.etag {
			t.Errorf("%s: %d %q, ETag %q", c.path, resp.StatusCode, b, resp.Header.Get("Etag"))
		}
		if got := resp.Header.Get("Refresh"); c.status != 502 && got != "0; url=/login" {
			t.Errorf("%s: Refresh %q", c.path, got)
		}
	}
}

// Empty gzip members: the bytes received are bounded too.
func TestHidePrefixGzipMembers(t *testing.T) {
	var member bytes.Buffer
	gzip.NewWriter(&member).Close()
	in := bytes.Repeat(member.Bytes(), (hideBodyMax+2*gzipExtra)/member.Len())
	src := bytes.NewReader(in)
	resp := &http.Response{Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(src)}
	_, ok, err := readBodyMax(resp, hideBodyMax)
	if read := len(in) - src.Len(); ok || err != nil || read > hideBodyMax+gzipExtra {
		t.Errorf("read %d bytes, ok %v, %v", read, ok, err)
	}
	if out, err := io.ReadAll(resp.Body); err != nil || !bytes.Equal(out, in) || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("%d bytes out of %d, %v: changed or cut", len(out), len(in), err)
	}

	// Data that does not compress, just under the limit.
	var zipped bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&zipped, gzip.NoCompression)
	zw.Write(make([]byte, hideBodyMax))
	zw.Close()
	resp = &http.Response{Header: http.Header{"Content-Encoding": {"gzip"}}, Body: io.NopCloser(&zipped)}
	if b, ok, err := readBodyMax(resp, hideBodyMax); !ok || err != nil || len(b) != hideBodyMax {
		t.Errorf("maximum size, stored: %d bytes, %v, %v", len(b), ok, err)
	}
}

func TestHidePrefixTooBig(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	const start = `<head><a href="/app/x/a">`
	big := start + strings.Repeat("x", hideBodyMax+1-len(start))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Etag", `"1"`)
		page := big
		if strings.HasSuffix(r.URL.Path, "max") {
			page = big[:hideBodyMax]
		}
		if r.Header.Get("Accept-Encoding") != "gzip" {
			io.WriteString(w, page)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		io.WriteString(zw, page)
		zw.Close()
	}))
	defer s.Close()
	p := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", HidePrefix: true}
	withTags := p
	withTags.Scripts = []Script{{Name: "a.js", Code: "1"}}
	for name, h := range map[string]http.Handler{"alone": p.Handler(), "with scripts": withTags.Handler()} {
		for _, ae := range []string{"", "gzip"} {
			logs.Reset()
			resp := do(h, hideGet("/big", "Accept-Encoding", ae))
			r := io.Reader(resp.Body)
			if resp.Header.Get("Content-Encoding") == "gzip" {
				zr, err := gzip.NewReader(r)
				if err != nil {
					t.Fatal(err)
				}
				r = zr
			}
			b, err := io.ReadAll(r)
			got := strings.Replace(string(b), `<script src="/app/x/__fygoos/a.js"></script>`, "", 1)
			if err != nil || got != big || resp.Header.Get("Etag") == "" {
				t.Errorf("%s, Accept-Encoding %q: %d bytes, %v, changed or cut", name, ae, len(b), err)
			}
			if n := strings.Count(logs.String(), `"/big" is over 16 MiB`); n != 1 {
				t.Errorf("%s: %d log lines: %s", name, n, logs.String())
			}
			if b := body(t, do(h, hideGet("/max", "Accept-Encoding", ae))); !strings.Contains(b, `href="/a"`) {
				t.Errorf("%s, Accept-Encoding %q: page of the maximum size not changed", name, ae)
			}
		}
	}
}

func TestHidePrefixStreams(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			c, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			buf.Flush()
			io.Copy(c, buf)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: \"/app/x/a\"\n\n")
		w.(http.Flusher).Flush()
		<-release
	}))
	defer s.Close()
	defer close(release)
	// Named by mistake: still streamed.
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", HidePrefix: true, HidePrefixIn: []string{"/*"}}.Handler()
	ts, err := listenTCP(h, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ts.stop(0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := &http.Client{}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+ts.addr()+"/events", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "data: \"/app/x/a\"\n" {
		t.Errorf("event: %q %v", line, err)
	}

	req, _ = http.NewRequestWithContext(ctx, "GET", "http://"+ts.addr()+"/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	ws, err := c.Do(req)
	if err != nil || ws.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", ws, err)
	}
	defer ws.Body.Close()
	const msg = `"/app/x/a"`
	io.WriteString(ws.Body.(io.Writer), msg)
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(ws.Body, b); err != nil || string(b) != msg {
		t.Errorf("WebSocket echo: %q %v", b, err)
	}
}

func TestHidePrefixInvalid(t *testing.T) {
	for name, p := range map[string]Proxy{
		"strip":          {HidePrefix: true, StripPrefix: true},
		"in alone":       {HidePrefixIn: []string{"/a.js"}},
		"bad pattern":    {HidePrefix: true, HidePrefixIn: []string{"/a["}},
		"empty pattern":  {HidePrefix: true, HidePrefixIn: []string{""}},
		"prefix in path": {HidePrefix: true, HidePrefixIn: []string{"/app/x/a.js"}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: accepted", name)
				}
			}()
			p.Prefix = "/app/x"
			p.Handler()
		}()
	}
}
