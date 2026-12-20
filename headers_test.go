package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func echo(t *testing.T, html string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; Path=/; HttpOnly")
		w.Header().Add("Set-Cookie", "b=2")
		w.Header().Add("Set-Cookie", "c=3; path=/app/x/api")
		w.Header().Set("X-Host", r.Host)
		for k, v := range r.Header {
			w.Header()["Echo-"+k] = v
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, html)
	}))
	t.Cleanup(s.Close)
	return s
}

func onSocket(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), socketKey{}, true))
}

func do(h http.Handler, r *http.Request) *http.Response {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

func spoofed() *http.Request {
	r := httptest.NewRequest("GET", "http://nas:5666/app/x/", nil)
	r.RemoteAddr = "192.168.1.50:40000"
	for _, k := range []string{"X-Forwarded-For", "X-Real-IP", "True-Client-IP", "Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Trim-Uid"} {
		r.Header.Set(k, "1.2.3.4")
	}
	return r
}

func TestForwardHeaders(t *testing.T) {
	s := echo(t, "x")
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x"}.Handler()

	resp := do(h, spoofed())
	want := map[string]string{
		"Echo-X-Forwarded-For": "192.168.1.50", "Echo-X-Real-Ip": "192.168.1.50", "Echo-X-Forwarded-Proto": "http",
		"Echo-True-Client-Ip": "", "Echo-Forwarded": "", "Echo-X-Forwarded-Host": "", "Echo-X-Trim-Uid": "", "X-Host": "nas:5666",
	}
	for k, v := range want {
		if got := resp.Header.Get(k); got != v {
			t.Errorf("tcp %s = %q, want %q", k, got, v)
		}
	}

	resp = do(h, onSocket(spoofed()))
	want = map[string]string{
		"Echo-X-Forwarded-For": "1.2.3.4", "Echo-X-Real-Ip": "1.2.3.4", "Echo-X-Trim-Uid": "1.2.3.4",
		"Echo-X-Forwarded-Proto": "1.2.3.4", "Echo-X-Forwarded-Host": "1.2.3.4", "Echo-True-Client-Ip": "", "Echo-Forwarded": "",
	}
	for k, v := range want {
		if got := resp.Header.Get(k); got != v {
			t.Errorf("socket %s = %q, want %q", k, got, v)
		}
	}
}

func TestScopeCookies(t *testing.T) {
	s := echo(t, "x")
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x/"}.Handler()
	got := do(h, onSocket(spoofed())).Header["Set-Cookie"]
	want := []string{"a=1; Path=/app/x; HttpOnly", "b=2; Path=/app/x", "c=3; path=/app/x/api"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("socket cookies = %q", got)
	}
	got = do(h, spoofed()).Header["Set-Cookie"]
	if got[0] != "a=1; Path=/; HttpOnly" || got[1] != "b=2" {
		t.Errorf("tcp cookies changed: %q", got)
	}
}

// A page fetched without text/html in Accept (service worker) may come
// gzipped: it still gets the scripts and the hashes.
func TestGzipHTML(t *testing.T) {
	var gotAE []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAE = append(gotAE, r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Type", "text/html")
		if r.Header.Get("Accept-Encoding") != "gzip" {
			io.WriteString(w, "<html><head><script>c</script></head></html>")
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		io.WriteString(zw, "<html><head><script>c</script></head></html>")
		zw.Close()
	}))
	defer s.Close()
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", CSP: CSPEnforce,
		Scripts: []Script{{Name: "a.js", Code: "1"}}}.Handler()

	r := httptest.NewRequest("GET", "/app/x/", nil)
	r.Header.Set("Accept", "*/*")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	resp := do(h, r)
	b, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("Content-Encoding") != "" || !bytes.Contains(b, []byte(`<head><script src="/app/x/__fygoos/a.js"></script><script>c</script>`)) {
		t.Errorf("gzip page: %q %s", resp.Header.Get("Content-Encoding"), b)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "'sha256-Ln0sA6lQeuJl7PW1NWiFpTOTogKdJBOUmXJloaJa78Y='") {
		t.Errorf("no hash: %s", resp.Header.Get("Content-Security-Policy"))
	}
	r.Header.Set("Accept-Encoding", "br")
	do(h, r)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Encoding", "gzip")
	do(h, r)
	// gzip only; none (the transport then asks for gzip and decompresses).
	if strings.Join(gotAE, "|") != "gzip|gzip|gzip" {
		t.Errorf("app got Accept-Encoding %q", gotAE)
	}
	if !acceptsGzip("br, gzip;q=0.5") || acceptsGzip("gzip;q=0") || acceptsGzip("br") {
		t.Error("acceptsGzip")
	}
}
