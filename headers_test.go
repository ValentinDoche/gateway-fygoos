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

func TestLoopbackPeerAs(t *testing.T) {
	s := echo(t, "x")
	const as = "192.0.2.1"
	cases := []struct {
		name   string
		as     string
		socket bool
		peer   string
		want   string
	}{
		{"ipv4", as, false, "127.0.0.1:40000", as},
		{"ipv4 other loopback", as, false, "127.8.9.10:40000", as},
		{"ipv6", as, false, "[::1]:40000", as},
		{"ipv6 zone", as, false, "[::1%lo]:40000", as},
		{"ipv4-mapped", as, false, "[::ffff:127.0.0.1]:40000", as},
		{"ipv4-mapped hex, zone", as, false, "[::ffff:7f00:2%lo]:40000", as},
		{"ipv6 value", "2001:db8::1", false, "127.0.0.1:40000", "2001:db8::1"},
		{"canonical value", "0:0:0:0:0:ffff:c000:201", false, "127.0.0.1:40000", as},
		{"no port", as, false, "127.0.0.1", as},
		{"empty peer", as, false, "", as},
		{"not an address", as, false, "localhost:40000", as},

		{"lan peer", as, false, "192.168.1.50:40000", "192.168.1.50"},
		{"ipv6 peer", as, false, "[2001:db8::5]:40000", "2001:db8::5"},
		{"link-local peer", as, false, "[fe80::1%eth0]:40000", "fe80::1%eth0"},
		{"mapped lan peer", as, false, "[::ffff:192.168.1.50]:40000", "::ffff:192.168.1.50"},

		{"socket", as, true, "127.0.0.1:40000", "1.2.3.4"},
		{"socket, unix peer", as, true, "@", "1.2.3.4"},

		{"unset, ipv4", "", false, "127.0.0.1:40000", "127.0.0.1"},
		{"unset, ipv6", "", false, "[::1]:40000", "::1"},
		{"unset, ipv4-mapped", "", false, "[::ffff:127.0.0.1]:40000", "::ffff:127.0.0.1"},
		{"unset, empty peer", "", false, "", ""},
		{"unset, socket", "", true, "@", "1.2.3.4"},
	}
	for _, c := range cases {
		h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", LoopbackPeerAs: c.as}.Handler()
		r := spoofed()
		r.RemoteAddr = c.peer
		proto, other := "http", ""
		if c.socket {
			r, proto, other = onSocket(r), "1.2.3.4", "1.2.3.4"
		}
		resp := do(h, r)
		want := map[string]string{
			"X-Forwarded-For": c.want, "X-Real-Ip": c.want, "X-Forwarded-Proto": proto,
			"X-Forwarded-Host": other, "X-Trim-Uid": other, "Forwarded": "", "True-Client-Ip": "",
		}
		for k, v := range want {
			if got := strings.Join(resp.Header.Values("Echo-"+k), "|"); got != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got, v)
			}
		}
	}

	// Nothing is added to a socket request without client headers.
	r := httptest.NewRequest("GET", "/app/x/", nil)
	r.RemoteAddr = "127.0.0.1:40000"
	resp := do(Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", LoopbackPeerAs: as}.Handler(), onSocket(r))
	for _, k := range clientHeaders {
		if v, ok := resp.Header["Echo-"+k]; ok {
			t.Errorf("socket: %s added: %q", k, v)
		}
	}
}

func TestLoopbackPeerAsInvalid(t *testing.T) {
	cases := []struct {
		as string
		ok bool
	}{
		{"", true}, {"192.0.2.1", true}, {"2001:db8::1", true}, {"::ffff:192.0.2.1", true},
		{"nas", false}, {" ", false}, {"192.0.2.1 ", false}, {"192.0.2.1:80", false}, {"192.0.2.0/24", false}, {"[2001:db8::1]", false},
		{"127.0.0.1", false}, {"127.1.2.3", false}, {"::1", false}, {"::1%lo", false}, {"::ffff:127.0.0.1", false},
		{"0.0.0.0", false}, {"::", false}, {"::%lo", false}, {"::ffff:0.0.0.0", false}, {"fe80::1%eth0", false},
		{"192.168.1.1", false}, {"fd00::1", false}, {"169.254.1.1", false}, {"239.1.2.3", false}, {"255.255.255.255", false},
		{"::127.0.0.1", false}, {"64:ff9b::7f00:1", false},
	}
	for _, c := range cases {
		func() {
			defer func() {
				if ok := recover() == nil; ok != c.ok {
					t.Errorf("%q: accepted = %v, want %v", c.as, ok, c.ok)
				}
			}()
			Proxy{Prefix: "/app/x", LoopbackPeerAs: c.as}.Handler()
		}()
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

func TestHostFromOrigin(t *testing.T) {
	s := echo(t, "x")
	target := strings.TrimPrefix(s.URL, "http://")
	req := func(host string, hdr map[string]string) *http.Request {
		r := httptest.NewRequest("GET", "http://x/app/x/css/a.css", nil)
		r.Host = host
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		return r
	}
	cases := []struct {
		name     string
		on       bool
		socket   bool
		host     string
		hdr      map[string]string
		wantHost string
		wantXFH  string
	}{
		{"referer port added", true, true, "192.168.1.2", map[string]string{"Referer": "http://192.168.1.2:5666/app/x/"}, "192.168.1.2:5666", "192.168.1.2:5666"},
		{"origin first", true, true, "nas.lan", map[string]string{"Origin": "https://NAS.lan:5667", "Referer": "http://nas.lan:9/"}, "NAS.lan:5667", "NAS.lan:5667"},
		{"other host name", true, true, "192.168.1.2", map[string]string{"Origin": "http://evil.example:5666"}, "192.168.1.2", ""},
		{"no port in origin", true, true, "nas.example", map[string]string{"Origin": "https://nas.example"}, "nas.example", ""},
		{"host has a port", true, true, "192.168.1.2:5666", map[string]string{"Referer": "http://192.168.1.2:8080/"}, "192.168.1.2:5666", ""},
		{"fygoos sent xfh", true, true, "192.168.1.2", map[string]string{"Referer": "http://192.168.1.2:5666/", "X-Forwarded-Host": "a:1"}, "192.168.1.2", "a:1"},
		{"no origin nor referer", true, true, "192.168.1.2", nil, "192.168.1.2", ""},
		{"not a web origin", true, true, "192.168.1.2", map[string]string{"Referer": "ftp://192.168.1.2:21/"}, "192.168.1.2", ""},
		{"tcp unchanged", true, false, "192.168.1.2", map[string]string{"Referer": "http://192.168.1.2:5666/"}, "192.168.1.2", ""},
		{"flag off", false, true, "192.168.1.2", map[string]string{"Referer": "http://192.168.1.2:5666/"}, "192.168.1.2", ""},
	}
	for _, c := range cases {
		h := Proxy{Target: target, Prefix: "/app/x", HostFromOrigin: c.on}.Handler()
		r := req(c.host, c.hdr)
		if c.socket {
			r = onSocket(r)
		}
		resp := do(h, r)
		if got := resp.Header.Get("X-Host"); got != c.wantHost {
			t.Errorf("%s: Host = %q, want %q", c.name, got, c.wantHost)
		}
		if got := resp.Header.Get("Echo-X-Forwarded-Host"); got != c.wantXFH {
			t.Errorf("%s: X-Forwarded-Host = %q, want %q", c.name, got, c.wantXFH)
		}
	}
}
