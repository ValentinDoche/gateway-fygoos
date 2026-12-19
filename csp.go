package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// CSPMode selects the Content-Security-Policy added by [Proxy].
//
// The policy is:
//
//	script-src 'self' 'sha256-…'; object-src 'none'; base-uri 'self'; report-uri <prefix>/__fygoos/csp-report
//
// with a hash for each inline <script> of the HTML page, so the app's own
// inline scripts run but injected ones do not. Inline event handlers
// (onclick=…), javascript: URLs and eval are blocked. Scripts injected by the
// gateway are served from 'self'. A policy already set by the app is kept:
// the gateway adds its own header, and browsers apply both, so the result is
// never weaker than the app's policy.
//
// Violations are posted to <prefix>/__fygoos/csp-report and logged.
type CSPMode string

const (
	CSPOff     CSPMode = "off"
	CSPReport  CSPMode = "report"  // Content-Security-Policy-Report-Only
	CSPEnforce CSPMode = "enforce" // Content-Security-Policy
)

const (
	cspReportMax   = 16 << 10
	cspLogsPerMin  = 10
	cspSampleLimit = 300
)

type cspPolicy struct {
	header string
	names  []string
	srcs   map[string][]string

	mu      sync.Mutex
	window  time.Time
	logged  int
	dropped int
}

func newCSP(mode CSPMode, extra []string, reportURI string) *cspPolicy {
	c := &cspPolicy{header: "Content-Security-Policy", srcs: map[string][]string{}}
	if mode == CSPReport {
		c.header += "-Report-Only"
	}
	c.add("script-src 'self'")
	c.add("object-src 'none'")
	c.add("base-uri 'self'")
	for _, e := range extra {
		for _, d := range strings.Split(e, ";") {
			c.add(d)
		}
	}
	c.add("report-uri " + reportURI)
	return c
}

// add merges a directive: its sources are added to the existing ones.
func (c *cspPolicy) add(d string) {
	f := strings.Fields(d)
	if len(f) == 0 {
		return
	}
	name := strings.ToLower(f[0])
	cur, ok := c.srcs[name]
	if !ok {
		c.names = append(c.names, name)
	}
	for _, s := range f[1:] {
		if s == "'none'" && len(cur) > 0 {
			continue
		}
		if len(cur) == 1 && cur[0] == "'none'" {
			cur = nil
		}
		if !slices.Contains(cur, s) {
			cur = append(cur, s)
		}
	}
	c.srcs[name] = cur
}

func (c *cspPolicy) value(hashes []string) string {
	var b strings.Builder
	for i, n := range c.names {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(n)
		srcs := c.srcs[n]
		if n == "script-src" || n == "script-src-elem" {
			srcs = append(slices.Clip(srcs), hashes...)
		}
		for _, s := range srcs {
			b.WriteByte(' ')
			b.WriteString(s)
		}
	}
	return b.String()
}

func (c *cspPolicy) apply(h http.Header, hashes []string) {
	h.Add(c.header, c.value(hashes))
}

// inlineScriptHashes returns the CSP hash of each non-empty inline <script>.
func inlineScriptHashes(b []byte) []string {
	lower := asciiLower(b)
	var out []string
	i := 0
	for {
		j := bytes.Index(lower[i:], []byte("<script"))
		if j < 0 {
			break
		}
		k := i + j + len("<script")
		if k >= len(b) {
			break
		}
		if c := lower[k]; c != '>' && c != '/' && !isSpace(c) {
			i = k
			continue
		}
		end, hasSrc := scanTag(lower, k)
		if end < 0 {
			break
		}
		close := bytes.Index(lower[end+1:], []byte("</script"))
		if close < 0 {
			break
		}
		close += end + 1
		if body := b[end+1 : close]; !hasSrc && len(body) > 0 {
			// The HTML parser turns CRLF and CR into LF before scripts run.
			body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
			body = bytes.ReplaceAll(body, []byte("\r"), []byte("\n"))
			sum := sha256.Sum256(body)
			h := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
			if !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
		i = close + len("</script")
	}
	return out
}

// scanTag reads the attributes of a lowercased tag from i, and returns the
// index of its closing '>' and whether it has a src attribute.
func scanTag(s []byte, i int) (end int, hasSrc bool) {
	for i < len(s) {
		switch c := s[i]; {
		case c == '>':
			return i, hasSrc
		case isSpace(c) || c == '/':
			i++
		default:
			st := i
			for i < len(s) && !isSpace(s[i]) && s[i] != '=' && s[i] != '>' && s[i] != '/' {
				i++
			}
			if string(s[st:i]) == "src" {
				hasSrc = true
			}
			for i < len(s) && isSpace(s[i]) {
				i++
			}
			if i < len(s) && s[i] == '=' {
				i++
				for i < len(s) && isSpace(s[i]) {
					i++
				}
				if i < len(s) && (s[i] == '"' || s[i] == '\'') {
					q := s[i]
					i++
					for i < len(s) && s[i] != q {
						i++
					}
					i++
				} else {
					for i < len(s) && !isSpace(s[i]) && s[i] != '>' {
						i++
					}
				}
			}
		}
	}
	return -1, hasSrc
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
}

// report logs a violation report, at most cspLogsPerMin a minute.
func (c *cspPolicy) report(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, cspReportMax))
	w.WriteHeader(http.StatusNoContent)
	if err != nil {
		return
	}
	c.mu.Lock()
	now := time.Now()
	if now.Sub(c.window) >= time.Minute {
		if c.dropped > 0 {
			log.Printf("csp: %d more reports not logged", c.dropped)
		}
		c.window, c.logged, c.dropped = now, 0, 0
	}
	ok := c.logged < cspLogsPerMin
	if ok {
		c.logged++
	} else {
		c.dropped++
	}
	c.mu.Unlock()
	if ok {
		log.Print(summarizeReport(b))
	}
}

// summarizeReport reads a report-uri body ({"csp-report": {...}}) or a
// Reporting API body ([{"type": "csp-violation", "body": {...}}]).
func summarizeReport(b []byte) string {
	var legacy struct {
		R struct {
			Doc       string `json:"document-uri"`
			Directive string `json:"effective-directive"`
			Violated  string `json:"violated-directive"`
			Blocked   string `json:"blocked-uri"`
			Source    string `json:"source-file"`
			Line      int    `json:"line-number"`
			Sample    string `json:"script-sample"`
			Mode      string `json:"disposition"`
		} `json:"csp-report"`
	}
	if json.Unmarshal(b, &legacy) == nil && legacy.R.Doc != "" {
		r := legacy.R
		if r.Directive == "" {
			r.Directive = r.Violated
		}
		return formatReport(r.Mode, r.Directive, r.Blocked, r.Doc, r.Source, r.Line, r.Sample)
	}
	var api []struct {
		Body struct {
			Doc       string `json:"documentURL"`
			Directive string `json:"effectiveDirective"`
			Blocked   string `json:"blockedURL"`
			Source    string `json:"sourceFile"`
			Line      int    `json:"lineNumber"`
			Sample    string `json:"sample"`
			Mode      string `json:"disposition"`
		} `json:"body"`
	}
	if json.Unmarshal(b, &api) == nil && len(api) > 0 && api[0].Body.Doc != "" {
		r := api[0].Body
		return formatReport(r.Mode, r.Directive, r.Blocked, r.Doc, r.Source, r.Line, r.Sample)
	}
	return "csp: unreadable report " + quote(string(b))
}

func formatReport(mode, directive, blocked, doc, source string, line int, sample string) string {
	if mode == "" {
		mode = "violation"
	}
	s := "csp " + mode + ": " + quote(directive) + " blocked " + quote(blocked) + " on " + quote(doc)
	if source != "" {
		s += " at " + quote(source) + ":" + itoa(line)
	}
	if sample != "" {
		s += " sample " + quote(sample)
	}
	return s
}

func quote(s string) string {
	if len(s) > cspSampleLimit {
		s = s[:cspSampleLimit] + "…"
	}
	b, _ := json.Marshal(s)
	return string(b)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
