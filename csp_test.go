package gateway

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestInlineScriptHashes(t *testing.T) {
	page := "<script src=x.js>ignored</script><SCRIPT type=\"module\" data-x='a>b'>a\r\nb</SCRIPT>" +
		"<script></script><scripts>no</scripts><script>a\nb</script><script\n>c</script >"
	got := inlineScriptHashes([]byte(page))
	// sha256("a\nb") and sha256("c")
	want := []string{"'sha256-fhj3NzEbLcOy8mndeDlrA1HxT7Zu+oefdoyyMYGIPHg='", "'sha256-Ln0sA6lQeuJl7PW1NWiFpTOTogKdJBOUmXJloaJa78Y='"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("hashes = %q", got)
	}
}

func TestCSP(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	s := echo(t, "<html><head><script>c</script></head></html>")
	target := strings.TrimPrefix(s.URL, "http://")
	report := Proxy{Target: target, Prefix: "/app/x", CSP: CSPReport, CSPExtra: []string{"script-src 'unsafe-eval'; worker-src blob:", "object-src 'self'"}}.Handler()
	r := spoofed()
	r.Header.Set("Accept", "text/html")
	resp := do(report, r)
	want := "script-src 'self' 'unsafe-eval' 'sha256-Ln0sA6lQeuJl7PW1NWiFpTOTogKdJBOUmXJloaJa78Y='; object-src 'self'; base-uri 'self'; worker-src blob:; report-uri /app/x/__fygoos/csp-report"
	if got := resp.Header.Get("Content-Security-Policy-Report-Only"); got != want {
		t.Errorf("report policy = %q", got)
	}
	if resp.Header.Get("Content-Security-Policy") != "" {
		t.Error("report mode set an enforced policy")
	}

	enforce := Proxy{Target: target, Prefix: "/app/x", CSP: CSPEnforce}.Handler()
	resp = do(enforce, r)
	want = "script-src 'self' 'sha256-Ln0sA6lQeuJl7PW1NWiFpTOTogKdJBOUmXJloaJa78Y='; object-src 'none'; base-uri 'self'; report-uri /app/x/__fygoos/csp-report"
	if got := resp.Header.Get("Content-Security-Policy"); got != want {
		t.Errorf("enforce policy = %q", got)
	}

	// An app policy is kept, ours is added.
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Content-Type", "text/html")
	}))
	defer s2.Close()
	h2 := Proxy{Target: strings.TrimPrefix(s2.URL, "http://"), Prefix: "/app/x", CSP: CSPEnforce}.Handler()
	if got := do(h2, r).Header.Values("Content-Security-Policy"); len(got) != 2 || got[0] != "default-src 'self'" {
		t.Errorf("app policy not kept: %q", got)
	}

	// Reports are logged, at most cspLogsPerMin a minute.
	body := `{"csp-report":{"document-uri":"http://nas/app/x/","effective-directive":"script-src-elem","blocked-uri":"inline","line-number":3,"source-file":"http://nas/app/x/","disposition":"report"}}`
	for i := 0; i < cspLogsPerMin+5; i++ {
		resp = do(report, httptest.NewRequest("POST", "/__fygoos/csp-report", strings.NewReader(body)))
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("report status %d", resp.StatusCode)
		}
	}
	if n := strings.Count(logs.String(), `csp report: "script-src-elem" blocked "inline"`); n != cspLogsPerMin {
		t.Errorf("%d reports logged, want %d:\n%s", n, cspLogsPerMin, logs.String())
	}
	big := strings.Repeat("x", cspReportMax+1)
	if resp = do(report, httptest.NewRequest("POST", "/app/x/__fygoos/csp-report", strings.NewReader(big))); resp.StatusCode != http.StatusNoContent {
		t.Errorf("big report status %d", resp.StatusCode)
	}
	if resp = do(report, httptest.NewRequest("GET", "/app/x/__fygoos/csp-report", nil)); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET report status %d", resp.StatusCode)
	}
}
