# gateway-fygoos

Go module `github.com/ValentinDoche/gateway-fygoos`, shared by the FygoOS app packages in `../` (see `../CLAUDE.md`). Repo https://github.com/ValentinDoche/gateway-fygoos. English everywhere, one commit per feature, no Co-Authored-By line.

## Layout

- `settings.go`: settings file format (`port_access`, `port`, `open_mode`) and `Addr()` (127.0.0.1:port, or :port when external).
- `serve.go`: `Serve`: Unix socket + TCP port from settings, re-read every 5 s, stops on SIGTERM.
- `proxy.go`: `Proxy`: reverse proxy, adds or strips the prefix, serves `Scripts` at `<prefix>/__fygoos/<name>` and injects them after `<head>`, `ModifyResponse` hook. `FlushInterval=-1` (SSE), WebSockets via httputil.
- `theme.go`: `ThemeScript`: replaces `matchMedia("(prefers-color-scheme: dark)")` with one driven by FygoOS's `<body theme-mode="dark">` (same origin through the gateway), MutationObserver for live changes, optional localStorage defaults.
- `cmd/gateway`: the binary packages ship, configured by flags.
- `docs/index.html`: full user documentation (flags, scripts, hooks, API). Update it with any change to flags or the API.

## Rules

- Generic only. App specifics go through flags (`-theme-storage`, `-inject`, `-strip-prefix`) or, if a flag isn't enough, the app's own main using the library. Add a flag only when a second app needs it.
- Keep the command's flags backward compatible: packages pin a tag but scripts pass flags.
- No dependencies outside the standard library.
- `go test ./...` before each commit. Tests run on Windows too (no Unix socket in tests).
- Release = annotated tag `vX.Y.Z` pushed to GitHub, then bump each package's `src/go.mod`: `go get -tool github.com/ValentinDoche/gateway-fygoos/cmd/gateway@vX.Y.Z` (command users: qui, Sonarr) or `go get github.com/ValentinDoche/gateway-fygoos@vX.Y.Z` (library users: OpenSpeedTest).
