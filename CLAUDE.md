# gateway-fygoos

Go module `github.com/ValentinDoche/gateway-fygoos`, shared by the FygoOS app packages in `../` (see `../CLAUDE.md`). Repo https://github.com/ValentinDoche/gateway-fygoos. English everywhere, one commit per feature, no Co-Authored-By line.

## Layout

- `settings.go`: settings file format (`port_access`, `port`, `open_mode`) and `Addr()` (127.0.0.1:port, or :port when external).
- `serve.go`: `Serve`: Unix socket + TCP port from settings, re-read every 5 s, stops on SIGTERM, error if the socket fails. `FromSocket(r)` (context value set by the socket server). Timeouts: ReadHeader 10 s, Idle 120 s, no Read/Write (SSE, WebSockets). TCP conns tracked (max 512) and all closed, hijacked included, when the address changes.
- `proxy.go`: `Proxy`: reverse proxy (`Rewrite`), adds or strips the prefix, serves `Scripts` at `<prefix>/__fygoos/<name>` and injects them after the document's `<head ...>` (not a `<head` after the first `<script`/`<body`), `ModifyResponse` hook (runs last). Drops client address headers; TCP: peer IP in X-Forwarded-For/X-Real-IP, X-Trim-* removed; socket: FygoOS's kept (X-Forwarded-For/Host/Proto, X-Real-IP, X-Trim-*), `Set-Cookie` Path=/ → prefix. Host kept. `FlushInterval=-1` (SSE), WebSockets via httputil. `HostFromOrigin` (`-host-from-origin`): on the socket, FygoOS drops its port from Host; take host:port from Origin/Referer (same host name only) for Host and X-Forwarded-Host (qBittorrent CSRF).
- `csp.go`: `CSPMode` (`-csp off|report|enforce`, `-csp-extra`): policy with hashes of the page's inline scripts, report endpoint `<prefix>/__fygoos/csp-report` (16 KiB, 10 logs/min). qui: enforce; Sonarr: enforce + `worker-src 'self' blob:`.
- `theme.go`: `ThemeScript`: replaces `matchMedia("(prefers-color-scheme: dark)")` with one driven by FygoOS's `<body theme-mode="dark">` (same origin through the gateway), MutationObserver for live changes, optional localStorage defaults.
- `logheaders.go`: `LogHeaders` (`-log-headers N`), debugging what FygoOS sends; hides credentials and query strings.
- `cmd/gateway`: the binary packages ship, configured by flags.
- `docs/index.html`: full user documentation (flags, scripts, hooks, API). Update it with any change to flags or the API.

## Rules

- Generic only. App specifics go through flags (`-theme-storage`, `-inject`, `-strip-prefix`, `-csp-extra`, `-host-from-origin`) or, if a flag isn't enough, the app's own main using the library. Add a flag only when a second app needs it.
- Keep the command's flags backward compatible: packages pin a tag but scripts pass flags.
- No dependencies outside the standard library.
- `go test ./...` before each commit. Tests run on Windows too (Unix socket tests skipped there; run them in WSL with `GOOS=linux go test -c`).
- CI (`test.yml`) runs `go vet` and `go test` on x86-64 and on a native ARM64 runner (`ubuntu-24.04-arm`) at each push; both must pass before a release tag.
- Release = annotated tag `vX.Y.Z` pushed to GitHub, then bump each package's `src/go.mod`: `go get -tool github.com/ValentinDoche/gateway-fygoos/cmd/gateway@vX.Y.Z` (command users: qui, Sonarr) or `go get github.com/ValentinDoche/gateway-fygoos@vX.Y.Z` (library users: OpenSpeedTest). Each package's `check-upstream.yml` (`gateway` job, every 8 h) opens an issue in its repo when a newer tag exists.
