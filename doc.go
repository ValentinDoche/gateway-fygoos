// Package gateway connects a web app to the FygoOS (fnOS) desktop.
//
// FygoOS opens app windows through its gateway, which talks to a Unix socket.
// Most apps only listen on TCP. This package:
//
//   - serves a handler on that socket and on the TCP port from the package's
//     settings file (localhost only, or all addresses with external access),
//     re-reading it every 5 seconds: [Serve];
//   - provides a reverse proxy to the app, with script injection, safe
//     client headers, an optional Content-Security-Policy and a response
//     hook: [Proxy], [CSPMode];
//   - provides a script that makes the app's auto theme follow FygoOS:
//     [ThemeScript].
//
// The gateway command (cmd/gateway) covers most apps with flags. Apps with
// special needs import the package and write their own small main.
package gateway
