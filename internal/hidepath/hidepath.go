// Package hidepath checks the path patterns of Proxy.HidePrefixIn. It is
// shared by the library and the command.
package hidepath

import (
	"errors"
	"path"
	"strings"
)

// Check refuses a pattern that is malformed (see [path.Match]) or can never
// match a request path without prefix.
func Check(prefix, pattern string) error {
	if !strings.HasPrefix(pattern, "/") {
		return errors.New("want a path that starts with /")
	}
	if prefix = strings.TrimSuffix(prefix, "/"); prefix != "" && strings.HasPrefix(pattern+"/", prefix+"/") {
		return errors.New("want the path without the prefix " + prefix)
	}
	_, err := path.Match(pattern, "")
	return err
}
