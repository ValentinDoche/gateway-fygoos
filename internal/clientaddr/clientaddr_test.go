package clientaddr

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in, want string
		reason   string // part of the error
	}{
		{"192.0.2.1", "192.0.2.1", ""},
		{"2001:db8::1", "2001:db8::1", ""},
		{"2001:DB8:0::1", "2001:db8::1", ""},
		{"::ffff:192.0.2.1", "192.0.2.1", ""},
		{"0:0:0:0:0:ffff:c000:201", "192.0.2.1", ""},
		{"64:ff9b::c000:201", "64:ff9b::c000:201", ""},
		{"172.32.0.1", "172.32.0.1", ""},
		{"100.63.255.255", "100.63.255.255", ""},
		{"100.128.0.1", "100.128.0.1", ""},
		{"2003:7f00:1::", "2003:7f00:1::", ""},
		{"64:ff9b:1::1", "64:ff9b:1::1", ""},
		{"64:ff9b::1:7f00:1", "64:ff9b::1:7f00:1", ""},
		{"::1:7f00:1", "::1:7f00:1", ""},

		{"", "", "empty"},
		{"nas", "", "want an IP"},
		{"192.0.2.1 ", "", "want an IP"},
		{"192.0.2.1:80", "", "want an IP"},
		{"192.0.2.0/24", "", "want an IP"},
		{"[2001:db8::1]", "", "want an IP"},
		{"2001:db8::1%eth0", "", "zone"},
		{"::ffff:192.0.2.1%eth0", "", "zone"},
		{"127.0.0.1", "", "loopback"},
		{"127.1.2.3", "", "loopback"},
		{"::1", "", "loopback"},
		{"::ffff:127.0.0.1", "", "loopback"},
		{"0.0.0.0", "", "unspecified"},
		{"::", "", "unspecified"},
		{"::ffff:0.0.0.0", "", "unspecified"},
		{"10.0.0.1", "", "private"},
		{"172.16.0.1", "", "private"},
		{"192.168.1.1", "", "private"},
		{"::ffff:192.168.1.1", "", "private"},
		{"fd00::1", "", "private"},
		{"169.254.1.1", "", "link-local"},
		{"fe80::1", "", "link-local"},
		{"224.0.0.1", "", "link-local"},
		{"ff02::1", "", "link-local"},
		{"239.1.2.3", "", "multicast"},
		{"ff0e::1", "", "multicast"},
		{"255.255.255.255", "", "broadcast"},
		{"0.1.2.3", "", "this network"},
		{"0.255.0.1", "", "this network"},
		{"100.64.0.1", "", "shared"},
		{"100.127.255.255", "", "shared"},
		{"fec0::1", "", "site-local"},
		{"feff::1", "", "site-local"},
		{"::127.0.0.1", "", "embeds 127.0.0.1"},
		{"::192.168.1.1", "", "embeds 192.168.1.1"},
		{"64:ff9b::7f00:1", "", "embeds 127.0.0.1"},
		{"64:ff9b::10.0.0.1", "", "embeds 10.0.0.1"},
		{"2002:7f00:1::", "", "embeds 127.0.0.1"},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if c.reason == "" {
			if err != nil || got != c.want {
				t.Errorf("%q = %q, %v, want %q", c.in, got, err, c.want)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.reason) {
			t.Errorf("%q = %q, error %v, want %q", c.in, got, err, c.reason)
		}
	}
}
