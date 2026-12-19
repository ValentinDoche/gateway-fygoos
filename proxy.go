package gateway

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// Script is a JavaScript file served by the proxy at <prefix>/__fygoos/<Name>
// and loaded first in every HTML page, before the app's own code.
type Script struct {
	Name string // file name, e.g. "theme.js"
	Code string
}

// Proxy forwards to an app that listens on TCP.
type Proxy struct {
	Target string // app address, e.g. "127.0.0.1:47476"
	Prefix string // gateway prefix, e.g. "/app/qui"

	// StripPrefix forwards paths without the prefix, for apps that have no
	// base URL setting. By default the prefix is kept (and added when a request
	// comes without it, e.g. on the external port), so the app must run with
	// base URL = Prefix.
	StripPrefix bool

	Scripts []Script

	// ModifyResponse runs after the script injection. Hook for app specifics.
	ModifyResponse func(*http.Response) error

	// Unavailable is the message shown while the app is not answering.
	Unavailable string
}

// Handler returns the proxy handler. It streams responses (SSE) and passes
// WebSocket upgrades.
func (p Proxy) Handler() http.Handler {
	base := strings.TrimSuffix(p.Prefix, "/")
	scripts := map[string]string{}
	var tags []byte
	for _, s := range p.Scripts {
		path := base + "/__fygoos/" + s.Name
		scripts[path] = s.Code
		tags = append(tags, `<script src="`+path+`"></script>`...)
	}
	msg := p.Unavailable
	if msg == "" {
		msg = "The app is starting, try again in a few seconds."
	}

	rp := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: p.Target})
	rp.FlushInterval = -1
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, msg, http.StatusBadGateway)
	}
	rp.ModifyResponse = func(resp *http.Response) error {
		if len(tags) > 0 {
			if err := injectTags(resp, tags); err != nil {
				return err
			}
		}
		if p.ModifyResponse != nil {
			return p.ModifyResponse(resp)
		}
		return nil
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path != base && !strings.HasPrefix(path, base+"/") {
			path = base + path
		}
		if code, ok := scripts[path]; ok {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			io.WriteString(w, code)
			return
		}
		if p.StripPrefix {
			path = strings.TrimPrefix(path, base)
			if path == "" {
				path = "/"
			}
		}
		r.URL.Path, r.URL.RawPath = path, ""
		// Get HTML uncompressed so the script tags can be added.
		if len(tags) > 0 && strings.Contains(r.Header.Get("Accept"), "text/html") {
			r.Header.Del("Accept-Encoding")
		}
		rp.ServeHTTP(w, r)
	})
}

// injectTags adds tags right after <head> in an uncompressed HTML response.
func injectTags(resp *http.Response, tags []byte) error {
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || resp.Header.Get("Content-Encoding") != "" {
		return nil
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}
	if i := bytes.Index(bytes.ToLower(b), []byte("<head>")); i >= 0 {
		i += len("<head>")
		b = append(b[:i:i], append(tags, b[i:]...)...)
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	return nil
}
