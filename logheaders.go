package gateway

import (
	"log"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
)

// LogHeaders logs the method, path, listener and request headers of the first
// n requests, for checking what the FygoOS gateway sends on the socket.
// Credentials are not logged: Cookie, Authorization, Proxy-Authorization and
// API key headers are hidden, query strings (e.g. ?apikey=) are left out of
// the path and of Referer.
func LogHeaders(h http.Handler, n int) http.Handler {
	if n <= 0 {
		return h
	}
	var count atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count.Add(1) <= int64(n) {
			from := "tcp " + r.RemoteAddr
			if FromSocket(r) {
				from = "socket"
			}
			keys := make([]string, 0, len(r.Header))
			for k := range r.Header {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				v := strings.Join(r.Header[k], ", ")
				switch {
				case secretHeader(k):
					v = "(hidden)"
				case k == "Referer" || k == "Origin":
					v = noQuery(v)
				}
				b.WriteString("\n  " + k + ": " + v)
			}
			path := r.URL.EscapedPath()
			if r.URL.RawQuery != "" {
				path += "?(hidden)"
			}
			log.Printf("request %s %s from %s, Host: %s%s", r.Method, path, from, r.Host, b.String())
		}
		h.ServeHTTP(w, r)
	})
}

func secretHeader(k string) bool {
	l := strings.ToLower(k)
	return l == "cookie" || l == "authorization" || l == "proxy-authorization" ||
		strings.Contains(l, "api-key") || strings.Contains(l, "apikey") ||
		strings.Contains(l, "token") || strings.Contains(l, "secret") || strings.Contains(l, "password")
}

// noQuery cuts the query string and fragment of a URL.
func noQuery(v string) string {
	if i := strings.IndexAny(v, "?#"); i >= 0 {
		return v[:i] + "?(hidden)"
	}
	return v
}
