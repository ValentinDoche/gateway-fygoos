package gateway

import (
	"os"
	"strconv"
	"strings"
)

// Settings is what the package scripts write to $TRIM_PKGVAR/settings:
//
//	port_access=true|false
//	port=<1024-65535>
//	open_mode=window|tab
//
// open_mode is only used by the scripts (desktop entry); the gateway ignores it.
type Settings struct {
	Port     int
	External bool
}

// ReadSettings parses a settings file. A missing file gives zero Settings.
func ReadSettings(path string) Settings {
	var s Settings
	b, _ := os.ReadFile(path)
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "port_access":
			s.External = v == "true"
		case "port":
			s.Port, _ = strconv.Atoi(v)
		}
	}
	return s
}

// Addr is the TCP address to listen on: the port on 127.0.0.1 (other apps on
// the NAS can use it), or on all addresses when external access is on. Empty
// when the port is not valid.
func (s Settings) Addr() string {
	if s.Port < 1024 || s.Port > 65535 {
		return ""
	}
	if s.External {
		return ":" + strconv.Itoa(s.Port)
	}
	return "127.0.0.1:" + strconv.Itoa(s.Port)
}
