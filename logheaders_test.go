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

func TestLogHeadersHidesSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	h := LogHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), 1)
	r := httptest.NewRequest("GET", "http://nas/app/x/api/v3/series?apikey=s1", nil)
	r.Header.Set("Cookie", "SID=s2")
	r.Header.Set("X-Api-Key", "s3")
	r.Header.Set("X-Csrf-Token", "s4")
	r.Header.Set("Referer", "http://nas:5666/app/x/?apikey=s5")
	r.Header.Set("User-Agent", "ua-visible")
	h.ServeHTTP(httptest.NewRecorder(), r)
	out := buf.String()
	for _, s := range []string{"s1", "s2", "s3", "s4", "s5"} {
		if strings.Contains(out, s) {
			t.Errorf("secret %s logged:\n%s", s, out)
		}
	}
	for _, s := range []string{"ua-visible", "/app/x/api/v3/series?(hidden)", "http://nas:5666/app/x/?(hidden)"} {
		if !strings.Contains(out, s) {
			t.Errorf("%q missing:\n%s", s, out)
		}
	}
}
