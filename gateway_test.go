package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsAddr(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "settings")
	for _, c := range []struct{ content, want string }{
		{"port_access=false\nport=7476\nopen_mode=tab\n", "127.0.0.1:7476"},
		{"port_access=true\nport=7476\n", ":7476"},
		{"port_access=true\nport=80\n", ""},
		{"", ""},
	} {
		os.WriteFile(f, []byte(c.content), 0644)
		if got := ReadSettings(f).Addr(); got != c.want {
			t.Errorf("%q: got %q, want %q", c.content, got, c.want)
		}
	}
	if got := ReadSettings(filepath.Join(dir, "missing")).Addr(); got != "" {
		t.Errorf("missing file: got %q", got)
	}
}

// app records the path it gets and answers with an HTML page.
func app(t *testing.T, seen *string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = r.URL.Path
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<html><head><title>x</title></head></html>")
	}))
	t.Cleanup(s.Close)
	return s
}

func get(t *testing.T, h http.Handler, path string) string {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Body.String()
}

func TestProxyPrefix(t *testing.T) {
	var seen string
	s := app(t, &seen)
	h := Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x"}.Handler()
	for path, want := range map[string]string{"/app/x/": "/app/x/", "/api/v1": "/app/x/api/v1", "/": "/app/x/"} {
		get(t, h, path)
		if seen != want {
			t.Errorf("%s: app got %s, want %s", path, seen, want)
		}
	}

	h = Proxy{Target: strings.TrimPrefix(s.URL, "http://"), Prefix: "/app/x", StripPrefix: true}.Handler()
	for path, want := range map[string]string{"/app/x/": "/", "/app/x/api": "/api", "/api": "/api"} {
		get(t, h, path)
		if seen != want {
			t.Errorf("strip %s: app got %s, want %s", path, seen, want)
		}
	}
}

func TestProxyScripts(t *testing.T) {
	var seen string
	s := app(t, &seen)
	called := false
	h := Proxy{
		Target:  strings.TrimPrefix(s.URL, "http://"),
		Prefix:  "/app/x",
		Scripts: []Script{{Name: "theme.js", Code: ThemeScript(map[string]string{"theme": "system"})}, {Name: "extra.js", Code: "1"}},
		ModifyResponse: func(*http.Response) error {
			called = true
			return nil
		},
	}.Handler()

	page := get(t, h, "/app/x/")
	want := `<head><script src="/app/x/__fygoos/theme.js"></script><script src="/app/x/__fygoos/extra.js"></script><title>`
	if !strings.Contains(page, want) {
		t.Errorf("page = %s", page)
	}
	if !called {
		t.Error("ModifyResponse hook not called")
	}
	js := get(t, h, "/__fygoos/theme.js") // without the prefix, as on the external port
	if !strings.Contains(js, `localStorage.setItem("theme", "system")`) || !strings.Contains(js, "theme-mode") {
		t.Errorf("theme.js = %s", js)
	}
	if strings.Contains(ThemeScript(nil), "localStorage") {
		t.Error("ThemeScript(nil) sets localStorage")
	}
}

func TestInjectTagsHead(t *testing.T) {
	tag := []byte("<s>")
	for _, c := range []struct{ in, want string }{
		{"<html><head><title>x</title></head>", "<html><head><s><title>x</title></head>"},
		{`<html><HEAD lang="en"><title>x`, `<html><HEAD lang="en"><s><title>x`},
		{"<header>a</header><head>b", "<header>a</header><head><s>b"},
		{`<div><script>var t = "<head>";</script></div>`, `<div><script>var t = "<head>";</script></div>`},
		{"<body><head>", "<body><head>"},
		{"no head", "no head"},
	} {
		if got := string(injectTags([]byte(c.in), tag)); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}
