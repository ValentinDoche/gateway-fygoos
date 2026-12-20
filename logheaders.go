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
// Cookie and Authorization values are not logged.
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
				if k == "Cookie" || k == "Authorization" {
					v = "(hidden)"
				}
				b.WriteString("\n  " + k + ": " + v)
			}
			log.Printf("request %s %s from %s, Host: %s%s", r.Method, r.URL.RequestURI(), from, r.Host, b.String())
		}
		h.ServeHTTP(w, r)
	})
}
