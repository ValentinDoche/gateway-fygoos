package gateway

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

const waitText = "x is starting, try again in a few seconds."

// noApp returns an address where nothing listens.
func noApp(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func navigation(path string) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	return r
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkPlain: the answer is exactly the one of http.Error, headers included.
func checkPlain(t *testing.T, name string, resp *http.Response, text string) {
	t.Helper()
	w := httptest.NewRecorder()
	http.Error(w, text, http.StatusBadGateway)
	want := w.Result()
	if b := body(t, resp); resp.StatusCode != 502 || b != text+"\n" || !reflect.DeepEqual(resp.Header, want.Header) {
		t.Errorf("%s: status %d, headers %v, body %q; want the plain 502", name, resp.StatusCode, resp.Header, b)
	}
}

func checkPage(t *testing.T, name string, resp *http.Response) {
	t.Helper()
	want := http.Header{
		"Content-Type":            {"text/html; charset=utf-8"},
		"X-Content-Type-Options":  {"nosniff"},
		"Cache-Control":           {"no-store"},
		"Retry-After":             {"5"},
		"Content-Security-Policy": {unavailableCSP},
	}
	got := resp.Header.Clone()
	got.Del("Date") // set by a real server, with the length
	got.Del("Content-Length")
	if b := body(t, resp); resp.StatusCode != 502 || !reflect.DeepEqual(got, want) || b != string(unavailablePage(waitText)) {
		t.Errorf("%s: status %d, headers %v, body %q; want the page", name, resp.StatusCode, resp.Header, b)
	}
}

func TestUnavailableByRequest(t *testing.T) {
	// Everything the gateway adds to the app's pages is on.
	h := Proxy{Target: noApp(t), Prefix: "/app/x", Unavailable: waitText, CSP: CSPEnforce, Scripts: []Script{{Name: "a.js", Code: "1"}}}.Handler()
	for _, c := range []struct {
		name, method string
		headers      map[string]string // empty value: header removed
		page         bool
	}{
		{"navigation", "GET", nil, true},
		{"navigation in a tab", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none"}, true},
		{"navigation in an iframe", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}, true},
		{"navigation in a frame", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "frame"}, true},
		{"Upgrade-Insecure-Requests", "GET", map[string]string{"Upgrade-Insecure-Requests": "1"}, true},
		{"Accept */*", "GET", map[string]string{"Accept": "*/*"}, false},
		{"Accept JSON", "GET", map[string]string{"Accept": "application/json"}, false},
		{"no Accept", "GET", map[string]string{"Accept": ""}, false},
		{"HEAD", "HEAD", nil, false},
		{"POST", "POST", nil, false},
		{"cors", "GET", map[string]string{"Sec-Fetch-Mode": "cors"}, false},
		{"image", "GET", map[string]string{"Sec-Fetch-Dest": "image"}, false},
		{"navigate, empty", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "empty"}, false},
		{"object", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "object"}, false},
		{"X-Requested-With", "GET", map[string]string{"X-Requested-With": "XMLHttpRequest"}, false},
		{"WebSocket", "GET", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, false},
		// Hop-by-hop headers don't reach the outgoing request.
		{"Upgrade without Connection", "GET", map[string]string{"Upgrade": "websocket"}, false},
		{"Connection names Sec-Fetch-Mode", "GET", map[string]string{"Connection": "Sec-Fetch-Mode", "Sec-Fetch-Mode": "cors"}, false},
	} {
		r := navigation("/app/x/")
		r.Method = c.method
		for k, v := range c.headers {
			r.Header.Set(k, v)
			if v == "" {
				r.Header.Del(k)
			}
		}
		if c.page {
			checkPage(t, c.name, do(h, r))
		} else {
			checkPlain(t, c.name, do(h, r), waitText)
		}
	}
}

// The app was reached: a reload could repeat what it did.
func TestUnavailableOtherErrors(t *testing.T) {
	hijack := func(answer string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			io.WriteString(c, answer)
			c.Close()
		}
	}
	ok := func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }
	_, refused := net.Dial("tcp", noApp(t))
	if refused == nil {
		t.Fatal("something listens")
	}
	for _, c := range []struct {
		name string
		app  http.HandlerFunc
		hook func(*http.Response) error
	}{
		{"hook error", ok, func(*http.Response) error { return errors.New("no") }},
		{"hook that cannot connect", ok, func(*http.Response) error { return refused }},
		{"closed before the answer", hijack(""), nil},
		{"closed in the page", hijack("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100\r\n\r\n<html>"), nil},
	} {
		s := httptest.NewServer(c.app)
		h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", Unavailable: waitText, CSP: CSPEnforce, ModifyResponse: c.hook}.Handler()
		checkPlain(t, c.name, do(h, navigation("/app/x/")), waitText)
		s.Close()
	}
}

// A streamed body cut short has already been answered with the app's status.
func TestUnavailableNotInCutBody(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, "part")
	}))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", Unavailable: waitText}.Handler()
	onListeners(t, h, func(t *testing.T, dial func() net.Conn) {
		c := dial()
		io.WriteString(c, "GET /app/x/ HTTP/1.1\r\nHost: x\r\nAccept: text/html\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "part" || err == nil {
			t.Errorf("status %d, body %q, error %v; want 200, the part, an error", resp.StatusCode, b, err)
		}
	})
}

// The app dies with the request it got on a kept-alive connection. The
// transport tries again on a new connection, which is refused: a dial error,
// but the app did get the request.
func TestUnavailableAppDiesOnReusedConn(t *testing.T) {
	for _, c := range []struct {
		name  string
		reset bool
	}{{"EOF", false}, {"RST", true}} {
		t.Run(c.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var peers []string // the handler's requests come one at a time
			srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				peers = append(peers, r.RemoteAddr)
				if r.URL.Path != "/app/x/die" {
					return
				}
				ln.Close()
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				if c.reset {
					conn.(*net.TCPConn).SetLinger(0)
				}
				conn.Close()
			})}
			go srv.Serve(ln)
			defer srv.Close()
			h := Proxy{Target: ln.Addr().String(), Prefix: "/app/x", Unavailable: waitText}.Handler()

			if resp := do(h, navigation("/app/x/")); resp.StatusCode != 200 {
				t.Fatalf("first request: status %d", resp.StatusCode)
			}
			checkPlain(t, "app died", do(h, navigation("/app/x/die")), waitText)
			if len(peers) != 2 || peers[0] != peers[1] {
				t.Errorf("requests came from %v, want 2 on the same connection", peers)
			}
			// Down for good, no connection left.
			checkPage(t, "app down", do(h, navigation("/app/x/die")))
		})
	}
}

func TestMarkNavigationKeepsTrace(t *testing.T) {
	calls := 0
	r := navigation("/")
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { calls++ },
	}))
	r = markNavigation(r)
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}
	if !wantsUnavailablePage(r, dial) {
		t.Error("no connection: no page")
	}
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	if calls != 1 || wantsUnavailablePage(r, dial) {
		t.Errorf("after a connection: earlier trace called %d times, want 1, and no page", calls)
	}
}

func TestUnavailableClientGone(t *testing.T) {
	h := Proxy{Target: noApp(t), Prefix: "/app/x", Unavailable: waitText}.Handler()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checkPlain(t, "cancelled", do(h, navigation("/app/x/").WithContext(ctx)), waitText)

	dial := &url.Error{Op: "Get", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}}
	r := markNavigation(navigation("/"))
	gone, cancel := context.WithCancel(r.Context())
	cancel()
	for _, c := range []struct {
		name string
		r    *http.Request
		err  error
		want bool
	}{
		{"dial", r, dial, true},
		{"read", r, &net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset")}, false},
		{"canceled", r, context.Canceled, false},
		{"dial cut by the client", r.WithContext(gone), dial, false},
		{"not a navigation", httptest.NewRequest("GET", "/", nil), dial, false},
	} {
		if got := wantsUnavailablePage(c.r, c.err); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestUnavailablePageContent(t *testing.T) {
	target := noApp(t)
	for _, c := range []struct{ msg, want string }{
		{"", "<p>The app is starting.</p>"},
		{waitText, "<p>" + waitText + "</p>"},
		{`<script>alert("1")</script> & 'x'`, "<p>&lt;script&gt;alert(&#34;1&#34;)&lt;/script&gt; &amp; &#39;x&#39;</p>"},
		{"one\ntwo", "<p>one\ntwo</p>"},
	} {
		h := Proxy{Target: target, Prefix: "/app/x", Unavailable: c.msg}.Handler()
		resp := do(h, navigation("/app/x/?q=secret"))
		page := body(t, resp)
		if !strings.Contains(page, c.want) || !strings.Contains(page, "<p>This page reloads by itself.</p>") {
			t.Errorf("%q: page = %s", c.msg, page)
		}
		// The reload, written out: every 5 seconds, of the same URL.
		for _, want := range []string{
			`<script>setTimeout(() => location.reload(), 5000)</script>`,
			`<noscript><meta http-equiv="refresh" content="5"></noscript>`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("%q: %s is not in the page", c.msg, want)
			}
		}
		if got := resp.Header.Get("Retry-After"); got != "5" {
			t.Errorf("%q: Retry-After = %q, want 5", c.msg, got)
		}
		if strings.Contains(page, "secret") {
			t.Errorf("%q: the page has the request's query", c.msg)
		}
		_, in, ok := strings.Cut(page, `<body class="unavailable">`)
		in, _, _ = strings.Cut(in, "</body>")
		// The FygoOS tests take a body with more than 5 elements for the app.
		if n := len(regexp.MustCompile(`<[a-z]`).FindAllString(in, -1)); !ok || n > 3 {
			t.Errorf("%q: %d elements in the body, want at most 3", c.msg, n)
		}

		plain := c.msg
		if plain == "" {
			plain = "The app is starting, try again in a few seconds."
		}
		checkPlain(t, plain, do(h, httptest.NewRequest("GET", "/app/x/", nil)), plain)
	}
}

func TestUnavailablePageCSP(t *testing.T) {
	target := noApp(t)
	for _, mode := range []CSPMode{CSPOff, CSPReport, CSPEnforce} {
		h := Proxy{Target: target, Prefix: "/app/x", CSP: mode, CSPExtra: []string{"script-src 'unsafe-inline'"}, Scripts: []Script{{Name: "a.js", Code: "1"}}}.Handler()
		resp := do(h, navigation("/app/x/"))
		page := body(t, resp)
		hash := func(tag string) string {
			m := regexp.MustCompile(`(?s)<`+tag+`>(.*?)</`+tag+`>`).FindAllStringSubmatch(page, -1)
			if len(m) != 1 {
				t.Fatalf("%s: %d <%s>, want 1", mode, len(m), tag)
			}
			sum := sha256.Sum256([]byte(m[0][1]))
			return base64.StdEncoding.EncodeToString(sum[:])
		}
		want := fmt.Sprintf("default-src 'none'; script-src 'sha256-%s'; style-src 'sha256-%s'; base-uri 'none'; form-action 'none'", hash("script"), hash("style"))
		if got := resp.Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != want {
			t.Errorf("%s: policy = %q, want only %q", mode, got, want)
		}
		if got := resp.Header.Values("Content-Security-Policy-Report-Only"); len(got) != 0 {
			t.Errorf("%s: report policy = %q", mode, got)
		}
		if strings.Contains(page, "__fygoos") {
			t.Errorf("%s: the gateway's scripts are in the page", mode)
		}
	}
}

func TestUnavailableThenApp(t *testing.T) {
	for _, c := range []struct {
		strip     bool
		path, app string
	}{
		{false, "/app/x/a?q=1", "/app/x/a?q=1"},
		{false, "/a?q=1", "/app/x/a?q=1"},
		{true, "/app/x/a?q=1", "/a?q=1"},
		{true, "/a?q=1", "/a?q=1"},
	} {
		t.Run(fmt.Sprintf("strip=%v%s", c.strip, c.path), func(t *testing.T) {
			target := noApp(t)
			h := Proxy{Target: target, Prefix: "/app/x", StripPrefix: c.strip, Unavailable: waitText}.Handler()
			raw := "GET " + c.path + " HTTP/1.1\r\nHost: x\r\nAccept: text/html\r\n\r\n"
			onListeners(t, h, func(t *testing.T, dial func() net.Conn) {
				checkPage(t, "no app", exchange(t, dial(), "GET", raw))

				ln, err := net.Listen("tcp", target)
				if err != nil {
					t.Fatal(err)
				}
				srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					io.WriteString(w, "app "+r.URL.RequestURI())
				})}
				go srv.Serve(ln)
				defer srv.Close()
				resp := exchange(t, dial(), "GET", raw)
				if b := body(t, resp); resp.StatusCode != 200 || b != "app "+c.app {
					t.Errorf("app listening: status %d, body %q; want 200, %q", resp.StatusCode, b, "app "+c.app)
				}
			})
		})
	}
}
