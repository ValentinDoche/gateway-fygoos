package gateway

import (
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
		"Echo-X-Forwarded-Proto": "", "Echo-True-Client-Ip": "", "Echo-Forwarded": "", "Echo-X-Forwarded-Host": "",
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
