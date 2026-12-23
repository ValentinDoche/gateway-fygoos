package gateway

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// onListeners runs f with the real servers around h: the TCP port and, except
// on Windows, the Unix socket.
func onListeners(t *testing.T, h http.Handler, f func(t *testing.T, dial func() net.Conn)) {
	run := func(t *testing.T, network, addr string) {
		f(t, func() net.Conn {
			c, err := net.Dial(network, addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			c.SetDeadline(time.Now().Add(10 * time.Second))
			return c
		})
	}
	t.Run("tcp", func(t *testing.T) {
		ts, err := listenTCP(h, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ts.stop(0)
		run(t, "tcp", ts.addr())
	})
	t.Run("socket", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix socket")
		}
		sock := filepath.Join(t.TempDir(), "s.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := newServer(h, true)
		go srv.Serve(ln)
		defer srv.Close()
		run(t, "unix", sock)
	})
}

// exchange sends a raw request and returns the response, its body read.
func exchange(t *testing.T, c net.Conn, method, raw string) *http.Response {
	t.Helper()
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp
}

func withLength(method, path, headers, body string) string {
	return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: x\r\n%sContent-Length: %d\r\n\r\n%s", method, path, headers, len(body), body)
}

func withChunks(method, path, body string) string {
	chunk := ""
	if body != "" {
		chunk = fmt.Sprintf("%x\r\n%s\r\n", len(body), body)
	}
	return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n%s0\r\n\r\n", method, path, chunk)
}

func TestRefuseGetHeadBody(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", CSP: CSPReport, Scripts: []Script{{Name: "a.js", Code: "1"}}}.Handler()
	upgrade := "Connection: Upgrade\r\nUpgrade: websocket\r\n"
	onListeners(t, h, func(t *testing.T, dial func() net.Conn) {
		for _, c := range []struct{ name, method, raw string }{
			{"GET length", "GET", withLength("GET", "/", "", "data")},
			{"HEAD length", "HEAD", withLength("HEAD", "/", "", "data")},
			{"GET chunked", "GET", withChunks("GET", "/", "data")},
			{"HEAD chunked", "HEAD", withChunks("HEAD", "/", "data")},
			{"GET chunked empty", "GET", withChunks("GET", "/", "")},
			{"HEAD chunked empty", "HEAD", withChunks("HEAD", "/", "")},
			{"GET upgrade", "GET", withLength("GET", "/", upgrade, "data")},
			{"GET expect", "GET", withLength("GET", "/", "Expect: 100-continue\r\n", "data")},
			{"GET script", "GET", withLength("GET", "/app/x/__fygoos/a.js", "", "x")},
			{"GET csp-report", "GET", withLength("GET", "/app/x/__fygoos/csp-report", "", "x")},
		} {
			conn := dial()
			resp := exchange(t, conn, c.method, c.raw)
			if resp.StatusCode != http.StatusBadRequest || !resp.Close {
				t.Errorf("%s: status %d, close %v; want 400, true", c.name, resp.StatusCode, resp.Close)
			}
			if !closed(conn, 5*time.Second) {
				t.Errorf("%s: connection still open", c.name)
			}
		}
		if n := requests.Load(); n != 0 {
			t.Errorf("app got %d requests, want none", n)
		}
	})
}

func TestBodyRuleKeepsOtherRequests(t *testing.T) {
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
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Got", r.Method+":"+string(b))
	}))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", Scripts: []Script{{Name: "a.js", Code: "code"}}}.Handler()
	onListeners(t, h, func(t *testing.T, dial func() net.Conn) {
		for _, m := range []string{"GET", "HEAD"} {
			for _, raw := range []string{m + " / HTTP/1.1\r\nHost: x\r\n\r\n", withLength(m, "/", "", "")} {
				resp := exchange(t, dial(), m, raw)
				if got := resp.Header.Get("X-Got"); resp.StatusCode != 200 || got != m+":" {
					t.Errorf("%q: status %d, app got %q", raw, resp.StatusCode, got)
				}
			}
		}
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
			for _, raw := range []string{withLength(m, "/", "", "data"), withChunks(m, "/", "data")} {
				resp := exchange(t, dial(), m, raw)
				if got := resp.Header.Get("X-Got"); resp.StatusCode != 200 || got != m+":data" {
					t.Errorf("%q: status %d, app got %q", raw, resp.StatusCode, got)
				}
			}
		}
		resp := exchange(t, dial(), "GET", "GET /app/x/__fygoos/a.js HTTP/1.1\r\nHost: x\r\n\r\n")
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "code" {
			t.Errorf("script: status %d, body %q", resp.StatusCode, b)
		}

		c := dial()
		io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("upgrade: %v %v", resp, err)
		}
		io.WriteString(c, "ping")
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil || string(b) != "ping" {
			t.Errorf("WebSocket echo: %q %v", b, err)
		}
	})
}
