// Command gateway connects an app that listens on TCP to the FygoOS desktop.
// See the README for the flags.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"path/filepath"
	"strings"

	gateway "github.com/ValentinDoche/gateway-fygoos"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var (
		socket   = flag.String("socket", "app.sock", "Unix socket for the FygoOS gateway")
		settings = flag.String("settings", "settings", "settings file (port_access=, port=)")
		target   = flag.String("target", "", "app address, e.g. 127.0.0.1:47476")
		prefix   = flag.String("prefix", "", "gateway prefix, e.g. /app/qui")
		strip    = flag.Bool("strip-prefix", false, "forward paths without the prefix (app has no base URL setting)")
		theme    = flag.Bool("theme", false, "make the app's auto theme follow FygoOS")
		message  = flag.String("unavailable", "", "message shown while the app is not answering")
		csp      = flag.String("csp", "off", "Content-Security-Policy: off, report or enforce")
		fromOrig = flag.Bool("host-from-origin", false, "socket: add the browser's port to Host from Origin/Referer (apps with a Host vs Origin CSRF check)")
		cspExtra list
		storage  list
		inject   list
	)
	flag.Var(&storage, "theme-storage", "key=value: localStorage default set with -theme (repeatable)")
	flag.Var(&inject, "inject", "JavaScript file loaded first in every page (repeatable)")
	flag.Var(&cspExtra, "csp-extra", "directive added to the policy, e.g. \"script-src 'unsafe-eval'\" (repeatable)")
	logHeaders := flag.Int("log-headers", 0, "log the headers of the first N requests (debugging)")
	flag.Parse()
	if *target == "" || *prefix == "" {
		log.Fatal("-target and -prefix are required")
	}

	mode := gateway.CSPMode(*csp)
	switch mode {
	case gateway.CSPOff, gateway.CSPReport, gateway.CSPEnforce:
	default:
		log.Fatalf("-csp %q: want off, report or enforce", *csp)
	}

	p := gateway.Proxy{Target: *target, Prefix: *prefix, StripPrefix: *strip, Unavailable: *message, CSP: mode, CSPExtra: cspExtra, HostFromOrigin: *fromOrig}
	if *theme {
		kv := map[string]string{}
		for _, s := range storage {
			k, v, ok := strings.Cut(s, "=")
			if !ok {
				log.Fatalf("-theme-storage %q: want key=value", s)
			}
			kv[k] = v
		}
		p.Scripts = append(p.Scripts, gateway.Script{Name: "theme.js", Code: gateway.ThemeScript(kv)})
	}
	for _, f := range inject {
		b, err := os.ReadFile(f)
		if err != nil {
			log.Fatal(err)
		}
		p.Scripts = append(p.Scripts, gateway.Script{Name: filepath.Base(f), Code: string(b)})
	}

	log.Printf("forwarding %s to %s", *prefix, *target)
	if err := gateway.Serve(context.Background(), gateway.LogHeaders(p.Handler(), *logHeaders), *socket, *settings); err != nil {
		log.Fatal(err)
	}
}
