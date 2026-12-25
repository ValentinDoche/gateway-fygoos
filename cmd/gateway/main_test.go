package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	gateway "github.com/ValentinDoche/gateway-fygoos"
)

// parse runs args through the command's own flags.
func parse(t *testing.T, args ...string) (gateway.Proxy, error) {
	t.Helper()
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	o := newOptions(fs)
	if err := fs.Parse(append([]string{"-target", "127.0.0.1:1", "-prefix", "/app/x"}, args...)); err != nil {
		t.Fatalf("%q: %v", args, err)
	}
	return o.proxy()
}

func TestLoopbackPeerAsFlag(t *testing.T) {
	if p, err := parse(t); err != nil || p.LoopbackPeerAs != "" {
		t.Errorf("no flag: %q, %v", p.LoopbackPeerAs, err)
	}
	cases := []struct {
		v  string
		ok bool
	}{
		{"192.0.2.1", true}, {"2001:db8::1", true}, {"0:0:0:0:0:ffff:c000:201", true},
		{"", false}, {"nas", false}, {"fe80::1%eth0", false}, {"127.0.0.1", false}, {"::1", false}, {"::ffff:127.0.0.1", false},
		{"0.0.0.0", false}, {"192.168.1.1", false}, {"fd00::1", false}, {"169.254.1.1", false}, {"239.1.2.3", false},
		{"255.255.255.255", false}, {"::127.0.0.1", false}, {"64:ff9b::7f00:1", false},
	}
	for _, c := range cases {
		p, err := parse(t, "-loopback-peer-as", c.v)
		if (err == nil) != c.ok {
			t.Errorf("%q: error %v, want accepted = %v", c.v, err, c.ok)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "-loopback-peer-as ") {
			t.Errorf("%q: error %q does not name the flag", c.v, err)
		}
		if c.ok && p.LoopbackPeerAs != c.v {
			t.Errorf("%q: Proxy got %q", c.v, p.LoopbackPeerAs)
		}
		// The library must agree (empty is its "off" value).
		if c.v != "" && handlerAccepts(c.v) != c.ok {
			t.Errorf("%q: the library and the flag disagree", c.v)
		}
	}
}

func handlerAccepts(v string) (ok bool) {
	defer func() { ok = recover() == nil }()
	gateway.Proxy{Prefix: "/app/x", LoopbackPeerAs: v}.Handler()
	return
}

func TestHidePrefixFlags(t *testing.T) {
	if p, err := parse(t); err != nil || p.HidePrefix || p.HidePrefixIn != nil {
		t.Errorf("no flag: %v, %q, %v", p.HidePrefix, p.HidePrefixIn, err)
	}
	p, err := parse(t, "-hide-prefix", "-hide-prefix-in", "/initialize.json", "-hide-prefix-in", "/assets/*.js")
	if err != nil || !p.HidePrefix || strings.Join(p.HidePrefixIn, " ") != "/initialize.json /assets/*.js" {
		t.Errorf("flags: %v, %q, %v", p.HidePrefix, p.HidePrefixIn, err)
	}
	for _, c := range []struct {
		want string
		args []string
	}{
		{"-strip-prefix", []string{"-hide-prefix", "-strip-prefix"}},
		{"-hide-prefix-in needs", []string{"-hide-prefix-in", "/a.js"}},
		{`-hide-prefix-in ""`, []string{"-hide-prefix", "-hide-prefix-in", ""}},
		{`-hide-prefix-in "/a["`, []string{"-hide-prefix", "-hide-prefix-in", "/a["}},
		{`-hide-prefix-in "/app/x/a.js"`, []string{"-hide-prefix", "-hide-prefix-in", "/app/x/a.js"}},
	} {
		if _, err := parse(t, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %v, want one with %q", c.args, err, c.want)
		}
	}
}
