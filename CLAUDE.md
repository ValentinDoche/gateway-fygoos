# gateway-fygoos

Go module `github.com/ValentinDoche/gateway-fygoos`, shared by the FygoOS app packages in `../` (see `../CLAUDE.md`). Repo https://github.com/ValentinDoche/gateway-fygoos. English everywhere, one commit per feature, no Co-Authored-By line.

## Layout

- `settings.go`: settings file format (`port_access`, `port`, `open_mode`) and `Addr()` (127.0.0.1:port, or :port when external).
- `serve.go`: `Serve`: Unix socket + TCP port from settings, re-read every 5 s, stops on SIGTERM, error if the socket fails. `FromSocket(r)` (context value set by the socket server). `PeerUID(r)`: UID of the process connected to the socket (`peercred_linux.go`, SO_PEERCRED; `peercred_other.go`: never known), since the socket is 0666. Timeouts: ReadHeader 10 s, Idle 120 s, no Read/Write (SSE, WebSockets). TCP conns tracked (max 512) and all closed, hijacked included, when the address changes.
- `proxy.go`: `Proxy`: reverse proxy (`Rewrite`), adds or strips the prefix, serves `Scripts` at `<prefix>/__fygoos/<name>` and injects them after the document's `<head ...>` (not a `<head` after the first `<script`/`<body`), `ModifyResponse` hook (runs last). Requests whose method does not take a body (GET, HEAD) are refused with 400 when they carry one, before anything else. Drops client address headers; TCP: peer IP in X-Forwarded-For/X-Real-IP, X-Trim-* removed; socket: FygoOS's kept (X-Forwarded-For/Host/Proto, X-Real-IP, X-Trim-*), `Set-Cookie` Path=/ → prefix. Host kept. `FlushInterval=-1` (SSE), WebSockets via httputil. `HostFromOrigin` (`-host-from-origin`): on the socket, FygoOS drops its port from Host; take host:port from Origin/Referer (same host name only) for Host and X-Forwarded-Host (qBittorrent CSRF). `LoopbackPeerAs` (`-loopback-peer-as`): on TCP, loopback or unreadable peer → this IP in X-Forwarded-For/X-Real-IP (apps that skip auth for localhost/local addresses: qBittorrent, *arr); sent in canonical form; panics on a refused value (`internal/clientaddr`), empty = off.
- `internal/clientaddr`: `Parse`: shared check of the `LoopbackPeerAs` address, used by the library and the command. Refuses only: loopback, unspecified and 0/8, private, shared 100.64/10, link-local, site-local, multicast, broadcast, IPv6 embedding one (mapped, compatible, NAT64, 6to4), zone, empty, not an IP. Returns the canonical form. Other special ranges not checked; recommended: 192.0.2.0/24, e.g. 192.0.2.1.
- `csp.go`: `CSPMode` (`-csp off|report|enforce`, `-csp-extra`): policy with hashes of the page's inline scripts, report endpoint `<prefix>/__fygoos/csp-report` (16 KiB, 10 logs/min). qui: enforce; Sonarr: enforce + `worker-src 'self' blob:`.
- `theme.go`: `ThemeScript`: replaces `matchMedia("(prefers-color-scheme: dark)")` with one driven by FygoOS's `<body theme-mode="dark">` (same origin through the gateway), MutationObserver for live changes, optional localStorage defaults.
- `logheaders.go`: `LogHeaders` (`-log-headers N`), debugging what FygoOS sends; hides credentials and query strings.
- `cmd/gateway`: the binary packages ship, configured by flags.
- `docs/index.html`: full user documentation (flags, scripts, hooks, API). Update it with any change to flags or the API.

## Scope

- This repo only. A session working here handles gateway-fygoos and nothing else: the app packages in `../` are read for context, never changed from here.
- Issues of the other repos are not handled here. A need found for a package may be opened as an issue in that package's repo; its discussion, implementation and release belong to that repo.
- Cause outside this repo: when a bug or a vulnerability has its cause outside this repo (the app behind the gateway, a dependency, FygoOS), explain it to the owner and wait for the answer before starting a workaround here. Analysis may start at once, implementation may not. Give: where the cause is, what is proven and what is not, and the options (work around it here, report it upstream, change the package configuration, do nothing).

## Rules

- Issues written by Claude (open, comment, close, reopen) go through `.github/workflows/issue.yml`, so that they come from `github-actions[bot]` and not from the owner: `gh workflow run issue.yml -f action=open -f app=<app> -f agent=<agent> -f title="..." -F body=@text.md`, or `-f action=comment|close|reopen -f number=N`. Each message starts with who writes it, "Claude · <app> · <agent>": `app` is the repo the conversation works on (not the one of the issue), `agent` is `Lead` for the conversation itself, or the subagent whose opinion it is (`Dev 1` to `Dev 4`, `QC 1`, `QC 2`, `Designer 1`, `Designer 2`), the same name for the whole issue. Never `gh issue create`, `comment` or `close` with the owner's account.
- Generic only. App specifics go through flags (`-theme-storage`, `-inject`, `-strip-prefix`, `-csp-extra`, `-host-from-origin`, `-loopback-peer-as`) or, if a flag isn't enough, the app's own main using the library. Add a flag only when a second app needs it.
- Keep the command's flags backward compatible: packages pin a tag but scripts pass flags.
- No dependencies outside the standard library.
- `go test ./...` before each commit. Tests run on Windows too (Unix socket tests skipped there; run them in WSL with `GOOS=linux go test -c`).
- CI (`test.yml`) runs `go vet` and `go test` on x86-64 and on a native ARM64 runner (`ubuntu-24.04-arm`) at each push; both must pass before a release tag.
- Release = annotated tag `vX.Y.Z` pushed to GitHub. The packages pin a tag in `src/go.mod` and take a new minor or patch tag by themselves (`check-upstream.yml`, every 8 h); it ships with their next version.
- Security version: add a line `Security: <what is fixed>` to the tag message (`git tag -a vX.Y.Z -m "vX.Y.Z" -m "Security: ..."`). Every package then releases it by itself, once its tests pass. Without that line no package releases for the gateway alone. A major version only opens an issue in each package.
- Tag message, as release notes: `Features`, `Fixes`, `Core` and `CI/CD` (only when the build, test or release process changes), only those with entries, one short professional line per change with the commit that makes it. Never a loose paragraph.
