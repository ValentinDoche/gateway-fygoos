package hidepath

import "testing"

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		pattern string
		ok      bool
	}{
		{"/initialize.json", true}, {"/assets/*.js", true}, {"/a[0-9]?.js", true}, {"/", true}, {"/app/xy/a.js", true},
		{"", false}, {"assets/*.js", false}, {"*.js", false}, {"/a[", false}, {"/assets/[a-.js", false}, {`/a\`, false},
		{"/app/x", false}, {"/app/x/initialize.json", false},
	} {
		if err := Check("/app/x/", c.pattern); (err == nil) != c.ok {
			t.Errorf("%q: error %v, want accepted = %v", c.pattern, err, c.ok)
		}
	}
}
