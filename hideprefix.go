package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/ValentinDoche/gateway-fygoos/internal/hidepath"
)

// hideBodyMax is the size, uncompressed, over which the prefix is not removed
// from a body.
const hideBodyMax = 16 << 20

// gzipExtra is how much a gzipped body may be over the limit as received: data
// that does not compress gets a little bigger.
const gzipExtra = 1 << 20

// prefixHider removes the prefix from the answers to TCP requests that came
// without it. See [Proxy.HidePrefix].
type prefixHider struct {
	base  string   // prefix without its last slash, e.g. "/app/x"
	segs  []string // its segments: "app", "x"
	named []string // Proxy.HidePrefixIn
}

// newPrefixHider returns nil when the option is off. It panics on options that
// do not go together, or on a bad pattern.
func newPrefixHider(p Proxy, base string) *prefixHider {
	if !p.HidePrefix {
		if len(p.HidePrefixIn) > 0 {
			panic("gateway: HidePrefixIn needs HidePrefix")
		}
		return nil
	}
	if p.StripPrefix {
		panic("gateway: HidePrefix and StripPrefix cannot be used together")
	}
	for _, pattern := range p.HidePrefixIn {
		if err := hidepath.Check(base, pattern); err != nil {
			panic("gateway: HidePrefixIn " + strconv.Quote(pattern) + ": " + err.Error())
		}
	}
	if base == "" {
		return nil
	}
	return &prefixHider{base: base, segs: strings.Split(strings.TrimPrefix(base, "/"), "/"), named: p.HidePrefixIn}
}

// firstCookies keeps only the first cookie of each name, over all the Cookie
// lines. Names are compared as they are, case included. Parts without a name are
// kept, and so are the text and the order of what stays. Without a repeated name
// it changes nothing.
func firstCookies(h http.Header) {
	seen := map[string]bool{}
	repeated := false
	var lines []string
	for _, line := range h["Cookie"] {
		var kept []string
		for _, part := range strings.Split(line, ";") {
			name, _, ok := strings.Cut(part, "=")
			name = strings.Trim(name, " \t")
			if ok && name != "" {
				if seen[name] {
					repeated = true
					continue
				}
				seen[name] = true
			}
			kept = append(kept, part)
		}
		if line = strings.Trim(strings.Join(kept, ";"), " \t"); line != "" {
			lines = append(lines, line)
		}
	}
	if repeated {
		h["Cookie"] = lines
	}
}

type hiddenKey struct{}

// hiddenRequest is in the context of a request whose answer must not show the
// prefix.
type hiddenRequest struct {
	path  string // as the client sent it, without the prefix
	named bool   // the path matches HidePrefixIn
}

// hidden returns nil for the requests that get the app's answer as it is.
func hidden(r *http.Request) *hiddenRequest {
	hr, _ := r.Context().Value(hiddenKey{}).(*hiddenRequest)
	return hr
}

// mark prepares a TCP request that came without the prefix. clientPath is its
// path before the prefix was added.
func (h *prefixHider) mark(r *http.Request, clientPath string) *http.Request {
	hr := &hiddenRequest{path: clientPath}
	for _, pattern := range h.named {
		if ok, _ := path.Match(pattern, clientPath); ok {
			hr.named = true
			break
		}
	}
	// The app's validators and byte ranges are those of its own body, not of
	// the changed one. A browser may also hold a page from before the option.
	// A range that is not of a named body is most likely a download.
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if hr.named || strings.Contains(r.Header.Get("Accept"), "text/html") {
			r.Header.Del("If-None-Match")
			r.Header.Del("If-Modified-Since")
		}
		if hr.named {
			r.Header.Del("Range")
			r.Header.Del("If-Range")
		}
	}
	return r.WithContext(context.WithValue(r.Context(), hiddenKey{}, hr))
}

// headers changes Location, Refresh and Set-Cookie.
func (h *prefixHider) headers(resp *http.Response, hr *hiddenRequest) {
	host := resp.Request.Host
	for i, v := range resp.Header["Location"] {
		resp.Header["Location"][i] = h.location(v, host, hr.path)
	}
	for i, v := range resp.Header["Refresh"] {
		resp.Header["Refresh"][i] = h.refresh(v, host, hr.path)
	}
	if cs := resp.Header["Set-Cookie"]; len(cs) > 0 {
		var out []string
		for _, c := range cs {
			out = append(out, h.cookies(c)...)
		}
		resp.Header["Set-Cookie"] = out
	}
}

// refresh changes the URL of a Refresh header, e.g. "0; url=/app/x/login".
func (h *prefixHider) refresh(v, host, clientPath string) string {
	const space = " \t"
	i := strings.IndexAny(v, ";,")
	if i < 0 {
		return v
	}
	u := strings.TrimLeft(v[i+1:], space)
	if len(u) >= 3 && strings.EqualFold(u[:3], "url") {
		if after, ok := strings.CutPrefix(strings.TrimLeft(u[3:], space), "="); ok {
			u = strings.TrimLeft(after, space)
		}
	}
	end := ""
	if u != "" && (u[0] == '"' || u[0] == '\'') {
		q := u[:1]
		u = u[1:]
		if n := strings.Index(u, q); n >= 0 {
			u, end = u[:n], u[n:]
		}
	}
	return v[:len(v)-len(u)-len(end)] + h.location(u, host, clientPath) + end
}

// location removes the prefix from a path, or from a URL on host.
func (h *prefixHider) location(loc, host, clientPath string) string {
	rest := loc
	for _, scheme := range []string{"http://", "https://", "//"} {
		if len(loc) >= len(scheme) && strings.EqualFold(loc[:len(scheme)], scheme) {
			rest = loc[len(scheme):]
			i := strings.IndexAny(rest, `/\?#`)
			if i < 0 || !strings.EqualFold(rest[:i], host) {
				return loc
			}
			rest = rest[i:]
			break
		}
	}
	origin := loc[:len(loc)-len(rest)]
	tail, ok := strings.CutPrefix(rest, h.base)
	switch {
	case !ok:
		return loc
	case tail == "" || tail[0] == '?' || tail[0] == '#':
		// The app sends "/app/x/" to "/app/x": both are "/" without the
		// prefix, and the browser would loop.
		if clientPath == "/" || clientPath == "" {
			return loc
		}
		return origin + "/" + tail
	case tail[0] != '/' || otherHost(tail[1:]):
		return loc
	}
	return origin + tail
}

// otherHost: a "/" before s would start the name of another host, as in
// "//host". Browsers read a backslash as a slash, and skip tabs and newlines.
func otherHost[T string | []byte](s T) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\t', '\n', '\r':
		case '/', '\\':
			return true
		default:
			return false
		}
	}
	return false
}

// cookies returns what replaces a Set-Cookie header. A cookie limited to the
// prefix gets the path "/". Two are sent, the app's own one first, for a cookie
// limited to a path below the prefix, which a page that comes back with the
// prefix may need (single sign-on), and for any deletion, as the browser may
// have the cookie from an address with the prefix.
func (h *prefixHider) cookies(c string) []string {
	short, below := h.shortCookie(c)
	if short != "" && (below || deletesCookie(c)) {
		return []string{c, short}
	}
	if short != "" {
		return []string{short}
	}
	return []string{c}
}

// deletions is for an answer that keeps the prefix. When the app deletes a
// cookie, as it does to sign out, the browser must also delete the one it got
// from an address without the prefix. It returns that second Set-Cookie for
// each one of header, or "". Only for a path that the app itself wrote under the
// prefix: call it before scopeCookies, or a deletion for "/" would reach the
// cookies of FygoOS.
func (h *prefixHider) deletions(header http.Header) []string {
	cs := header["Set-Cookie"]
	extra := make([]string, len(cs))
	for i, c := range cs {
		if deletesCookie(c) {
			extra[i], _ = h.shortCookie(c)
		}
	}
	return extra
}

// addDeletions adds what deletions returned, each one after its own header.
func addDeletions(header http.Header, extra []string) {
	var out []string
	for i, c := range header["Set-Cookie"] {
		out = append(out, c)
		if extra[i] != "" {
			out = append(out, extra[i])
		}
	}
	if len(out) > 0 {
		header["Set-Cookie"] = out
	}
}

// shortCookie returns c with the path that an address without the prefix needs,
// or "" if its path is not the prefix nor below it. The last Path counts, as in
// browsers.
func (h *prefixHider) shortCookie(c string) (short string, below bool) {
	parts := strings.Split(c, ";")
	found := false
	for i := 1; i < len(parts); i++ {
		k, v, _ := strings.Cut(parts[i], "=")
		if !strings.EqualFold(strings.TrimSpace(k), "path") {
			continue
		}
		found, below = false, false
		v = strings.TrimSpace(v)
		if v == h.base || v == h.base+"/" {
			parts[i] = " Path=/"
			found = true
		} else if tail, ok := strings.CutPrefix(v, h.base); ok && tail[0] == '/' {
			parts[i] = " Path=" + tail
			found, below = true, true
		}
	}
	if !found {
		return "", false
	}
	return strings.Join(parts, ";"), below
}

// deletesCookie: the browser deletes the cookie. As in browsers, Max-Age wins
// over Expires, the last of each counts, and values they can't read do not.
func deletesCookie(c string) bool {
	hasAge, ageOver, expired := false, false, false
	_, attrs, _ := strings.Cut(c, ";")
	for _, a := range strings.Split(attrs, ";") {
		k, v, _ := strings.Cut(a, "=")
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "max-age":
			digits, negative := strings.CutPrefix(v, "-")
			if digits != "" && strings.Trim(digits, "0123456789") == "" {
				hasAge, ageOver = true, negative || strings.Trim(digits, "0") == ""
			}
		case "expires":
			t, err := http.ParseTime(v)
			for _, layout := range []string{"Mon, 2 Jan 2006 15:04:05 MST", "Mon, 2-Jan-2006 15:04:05 MST"} {
				if err != nil {
					t, err = time.Parse(layout, v)
				}
			}
			if err == nil {
				expired = !t.After(time.Now())
			}
		}
	}
	if hasAge {
		return ageOver
	}
	return expired
}

// wants: the body of this response must be changed.
func (hr *hiddenRequest) wants(resp *http.Response) bool {
	if resp.StatusCode < 200 || resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusPartialContent || resp.StatusCode == http.StatusNotModified {
		return false
	}
	ce := resp.Header.Get("Content-Encoding")
	ct := resp.Header.Get("Content-Type")
	return (ce == "" || ce == "gzip") && !strings.HasPrefix(ct, "text/event-stream") &&
		(hr.named || strings.HasPrefix(ct, "text/html"))
}

// body changes a response that the HTML rewrite of [Proxy.Handler] does not
// read. The answer to HEAD loses the headers that describe the app's own body.
func (h *prefixHider) body(resp *http.Response, hr *hiddenRequest) error {
	if !hr.wants(resp) {
		return nil
	}
	if resp.Request.Method == http.MethodHead {
		resp.Header.Del("Content-Length")
		dropValidators(resp.Header)
		return nil
	}
	b, ok, err := readBodyMax(resp, hideBodyMax)
	if err != nil {
		return err
	}
	if !ok {
		logTooBig(hr.path)
		return nil
	}
	b = h.remove(b, strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html"))
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	dropValidators(resp.Header)
	return nil
}

// page changes an HTML page that is already read.
func (h *prefixHider) page(resp *http.Response, hr *hiddenRequest, b []byte) []byte {
	if !hr.wants(resp) {
		return b
	}
	if len(b) > hideBodyMax {
		logTooBig(hr.path)
		return b
	}
	dropValidators(resp.Header)
	return h.remove(b, true)
}

func logTooBig(path string) {
	log.Printf("hide-prefix: %s is over %d MiB, sent with the prefix", quote(path), hideBodyMax>>20)
}

func dropValidators(h http.Header) {
	for _, k := range []string{"Etag", "Last-Modified", "Accept-Ranges"} {
		h.Del(k)
	}
}

// readBodyMax reads the response body, gunzipped. If it is over max bytes, or
// max+gzipExtra as received, ok is false and the response is as before the call.
func readBodyMax(resp *http.Response, max int64) (b []byte, ok bool, err error) {
	body := resp.Body
	defer func() {
		if ok || err != nil {
			body.Close()
		}
	}()
	var read []byte
	big := false
	if resp.Header.Get("Content-Encoding") == "gzip" {
		// Many empty gzip members: a lot to receive for no byte of the body.
		var raw bytes.Buffer
		lr := &io.LimitedReader{R: body, N: max + gzipExtra}
		b, err = gunzip(io.TeeReader(lr, &raw), max+1)
		read, big = raw.Bytes(), lr.N == 0 // then err only says that it was cut
	} else {
		b, err = io.ReadAll(io.LimitReader(body, max+1))
		read = b
	}
	if err != nil && !big {
		return nil, false, err
	}
	if big || int64(len(b)) > max {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(read), body), body}
		return nil, false, nil
	}
	resp.Header.Del("Content-Encoding")
	return b, true, nil
}

// gunzip reads at most max bytes. An empty r is an empty body.
func gunzip(r io.Reader, max int64) ([]byte, error) {
	zr, err := gzip.NewReader(r)
	if err == io.EOF {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, max))
}

// remove takes the prefix out of the URLs of a page, script or JSON body.
//
// It is only removed as whole path segments at the start of a path:
//
//	"/app/x/a"  -> "/a"     also as "\/app\/x\/a"
//	"/app/x?a"  -> "/?a"    same with #
//	"/app/x"    -> ""       a base that the app puts before its paths
//	href="/app/x" -> href="/"   in the tags of a page, also src, action and
//	                            formaction, and content="0;url='/app/x'", but
//	                            content="/app/x" gives content=""
//
// Everything else keeps the prefix, which works too: "/app/xy", a prefix after
// a host name or another path, "/app/x//host" (it would become another host),
// other escapes ("\u002F", "%2F", "&#47;"), slashes that are not all written
// the same way (the regular expression /app\/x/), and the prefix alone when it
// is not a whole string. In a page, value attributes and the text of a
// <textarea> or <option> are data that a form sends back: they are not changed.
// Nor are attributes with the slashes written "\/", except scripts (onclick).
func (h *prefixHider) remove(b []byte, page bool) []byte {
	first := []byte("/" + h.segs[0])
	var out []byte
	done := 0
	scan := pageScanner{b: b}
	for i := 0; ; {
		j := bytes.Index(b[i:], first)
		if j < 0 {
			break
		}
		slash := i + j
		i = slash + 1
		start := slash
		for start > 0 && b[start-1] == '\\' {
			start--
		}
		if slash-start > 1 || !startsURL(b[:start]) {
			continue
		}
		slashForm := b[start : slash+1]
		end := h.matchEnd(b, start, slashForm)
		if end < 0 {
			continue
		}
		link := false
		if page {
			attr, element := scan.at(start)
			if attr == "value" || element == "textarea" || element == "option" {
				continue
			}
			// In a URL a backslash is a slash: "\/a" may be another host.
			if attr != "" && len(slashForm) > 1 && !strings.HasPrefix(attr, "on") {
				continue
			}
			switch attr {
			case "href", "src", "action", "formaction":
				link = true
			case "content":
				// A URL quoted in "0;url='/app/x'". The whole value is a base.
				link = start != scan.value
			}
		}
		repl, ok := replacement(b, start, end, slashForm, link)
		if !ok {
			continue
		}
		out = append(append(out, b[done:start]...), repl...)
		done, i = end, end
	}
	if done == 0 {
		return b
	}
	return append(out, b[done:]...)
}

// matchEnd returns the end of the prefix that starts at i, or -1. slash is how
// its slashes are written: "/" or "\/".
func (h *prefixHider) matchEnd(b []byte, i int, slash []byte) int {
	for _, seg := range h.segs {
		if !bytes.HasPrefix(b[i:], slash) || !bytes.HasPrefix(b[i+len(slash):], []byte(seg)) {
			return -1
		}
		i += len(slash) + len(seg)
	}
	return i
}

// replacement returns what takes the place of the prefix, b[start:end]. link:
// it is a link in a tag, where an empty URL means the current page.
func replacement(b []byte, start, end int, slash []byte, link bool) (repl []byte, ok bool) {
	rest := b[end:]
	if tail, ok := bytes.CutPrefix(rest, slash); ok {
		// "&" may be an escaped slash or tab in a page.
		return nil, !otherHost(tail) && !bytes.HasPrefix(bytes.TrimLeft(tail, "\t\r\n"), []byte("&"))
	}
	if len(rest) > 0 && (rest[0] == '?' || rest[0] == '#') {
		return slash, true
	}
	if !quoted(b[:start], rest) {
		return nil, false
	}
	if link {
		return slash, true
	}
	return nil, true
}

// startsURL: a slash after before starts a path. It does not after a part of a
// URL, whose host could change: "/<tab>/app/x/a", "https:/app/x/a",
// "&#47;/app/x/a". Nor after "<": "</app/x/script>" must not become an end tag.
func startsURL(before []byte) bool {
	if len(before) == 0 {
		return true
	}
	switch c := before[len(before)-1]; {
	case c == ';':
		return endsWithQuote(before) // "&quot;"
	case isLetter(c), '0' <= c && c <= '9', c >= 0x80:
		return false
	default:
		return strings.IndexByte("/._-~%]:<\t\r\n", c) < 0
	}
}

var quotes = []string{`"`, `'`, "`", "&quot;", "&#34;", "&#x22;", "&apos;", "&#39;", "&#x27;"}

// quoted: before ends with a quote and after starts with the same one, both
// after a backslash or none.
func quoted(before, after []byte) bool {
	for _, q := range quotes {
		if b, ok := bytes.CutSuffix(before, []byte(q)); ok {
			if bytes.HasSuffix(b, []byte(`\`)) {
				q = `\` + q
			}
			return bytes.HasPrefix(after, []byte(q))
		}
	}
	return false
}

func endsWithQuote(b []byte) bool {
	for _, q := range quotes {
		if bytes.HasSuffix(b, []byte(q)) {
			return true
		}
	}
	return false
}
