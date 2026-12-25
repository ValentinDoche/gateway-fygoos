// Command gateway connects an app that listens on TCP to the FygoOS desktop.
// See the README for the flags.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	gateway "github.com/ValentinDoche/gateway-fygoos"
	"github.com/ValentinDoche/gateway-fygoos/internal/clientaddr"
	"github.com/ValentinDoche/gateway-fygoos/internal/hidepath"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

// options are the command's flags.
type options struct {
	socket, settings       *string
	target, prefix         *string
	strip, theme, fromOrig *bool
	hide                   *bool
	hideIn                 list
	message, csp           *string
	logHeaders             *int
	cspExtra               list
	storage                list
	inject                 list
	peerAs                 *string // nil: flag not given
}

func newOptions(fs *flag.FlagSet) *options {
	o := &options{
		socket:   fs.String("socket", "app.sock", "Unix socket for the FygoOS gateway"),
		settings: fs.String("settings", "settings", "settings file (port_access=, port=)"),
		target:   fs.String("target", "", "app address, e.g. 127.0.0.1:47476"),
		prefix:   fs.String("prefix", "", "gateway prefix, e.g. /app/qui"),
		strip:    fs.Bool("strip-prefix", false, "forward paths without the prefix (app has no base URL setting)"),
		theme:    fs.Bool("theme", false, "make the app's auto theme follow FygoOS"),
		message:  fs.String("unavailable", "", "message shown while the app is not answering; browsers get a page that reloads by itself"),
		csp:      fs.String("csp", "off", "Content-Security-Policy: off, report or enforce"),
		fromOrig: fs.Bool("host-from-origin", false, "socket: add the browser's port to Host from Origin/Referer (apps with a Host vs Origin CSRF check)"),
	}
	o.hide = fs.Bool("hide-prefix", false, "TCP port: requests without the prefix get answers without it (app with base URL = prefix)")
	fs.Var(&o.hideIn, "hide-prefix-in", "with -hide-prefix: `path` pattern, without the prefix, of a script or JSON file that holds the base URL, e.g. \"/assets/*.js\" (repeatable)")
	fs.Var(&o.storage, "theme-storage", "key=value: localStorage default set with -theme (repeatable)")
	fs.Var(&o.inject, "inject", "JavaScript file loaded first in every page (repeatable)")
	fs.Var(&o.cspExtra, "csp-extra", "directive added to the policy, e.g. \"script-src 'unsafe-eval'\" (repeatable)")
	// Not a String flag: an empty value (e.g. an unset variable in a script)
	// must be refused, not turn the option off.
	fs.Func("loopback-peer-as", "TCP port: client `ip` given to the app instead of a loopback peer address (apps that skip authentication for local clients)", func(v string) error {
		o.peerAs = &v
		return nil
	})
	o.logHeaders = fs.Int("log-headers", 0, "log the headers of the first N requests (debugging)")
	return o
}

// proxy checks the flags and returns the proxy they describe.
func (o *options) proxy() (gateway.Proxy, error) {
	var none gateway.Proxy
	if *o.target == "" || *o.prefix == "" {
		return none, errors.New("-target and -prefix are required")
	}

	if *o.hide && *o.strip {
		return none, errors.New("-hide-prefix and -strip-prefix cannot be used together")
	}
	if len(o.hideIn) > 0 && !*o.hide {
		return none, errors.New("-hide-prefix-in needs -hide-prefix")
	}
	for _, pattern := range o.hideIn {
		if err := hidepath.Check(*o.prefix, pattern); err != nil {
			return none, fmt.Errorf("-hide-prefix-in %q: %w", pattern, err)
		}
	}

	mode := gateway.CSPMode(*o.csp)
	switch mode {
	case gateway.CSPOff, gateway.CSPReport, gateway.CSPEnforce:
	default:
		return none, fmt.Errorf("-csp %q: want off, report or enforce", *o.csp)
	}

	p := gateway.Proxy{Target: *o.target, Prefix: *o.prefix, StripPrefix: *o.strip, Unavailable: *o.message, CSP: mode, CSPExtra: o.cspExtra, HostFromOrigin: *o.fromOrig, HidePrefix: *o.hide, HidePrefixIn: o.hideIn}
	if o.peerAs != nil {
		if _, err := clientaddr.Parse(*o.peerAs); err != nil {
			return none, fmt.Errorf("-loopback-peer-as %q: %w", *o.peerAs, err)
		}
		p.LoopbackPeerAs = *o.peerAs
	}
	if *o.theme {
		kv := map[string]string{}
		for _, s := range o.storage {
			k, v, ok := strings.Cut(s, "=")
			if !ok {
				return none, fmt.Errorf("-theme-storage %q: want key=value", s)
			}
			kv[k] = v
		}
		p.Scripts = append(p.Scripts, gateway.Script{Name: "theme.js", Code: gateway.ThemeScript(kv)})
	}
	for _, f := range o.inject {
		b, err := os.ReadFile(f)
		if err != nil {
			return none, err
		}
		p.Scripts = append(p.Scripts, gateway.Script{Name: filepath.Base(f), Code: string(b)})
	}
	return p, nil
}

func main() {
	o := newOptions(flag.CommandLine)
	flag.Parse()
	p, err := o.proxy()
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("forwarding %s to %s", p.Prefix, p.Target)
	if err := gateway.Serve(context.Background(), gateway.LogHeaders(p.Handler(), *o.logHeaders), *o.socket, *o.settings); err != nil {
		log.Fatal(err)
	}
}
