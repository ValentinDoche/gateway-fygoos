# gateway-fygoos

Connects a web app to the FygoOS (fnOS) desktop, for native App Center packages.

FygoOS opens app windows through its gateway, which talks to a Unix socket in the package. Most apps only listen on TCP. The gateway listens on that socket and forwards to the app. It also opens the app's port from the package settings: on `127.0.0.1` only, so other apps on the NAS can use it, or on all addresses when external access is on. Changes apply within 5 seconds.

Full documentation (adding a script, hooks, library reference): [docs/index.html](https://htmlpreview.github.io/?https://github.com/ValentinDoche/gateway-fygoos/blob/main/docs/index.html), also readable on GitHub Pages if enabled for `docs/`.

Used by [qui-fygoos](https://github.com/ValentinDoche/qui-fygoos), [sonarr-fygoos](https://github.com/ValentinDoche/sonarr-fygoos) and [openspeedtest-fygoos](https://github.com/ValentinDoche/openspeedtest-fygoos).

## Command

```bash
gateway -socket "$TRIM_APPDEST/app.sock" -settings "$TRIM_PKGVAR/settings" \
  -target 127.0.0.1:48989 -prefix /app/sonarr -theme
```

| Flag | Use |
|---|---|
| `-socket` | Unix socket named in the desktop entry (`gatewaySocket`). |
| `-settings` | Settings file written by the package scripts: `port_access=true\|false`, `port=<n>`. |
| `-target` | Where the app listens, on localhost. |
| `-prefix` | Gateway prefix (`gatewayPrefix`). The app should use it as its base URL; requests without it (external port) get it added. |
| `-strip-prefix` | For apps without a base URL setting: forward paths without the prefix. |
| `-theme` | Make the app's auto/system theme follow the FygoOS theme, live. |
| `-theme-storage key=value` | With `-theme`: localStorage default for apps that keep the theme mode there (qui: `theme=system`). Repeatable. |
| `-inject file.js` | Load an app-specific script first in every page. Repeatable. |
| `-unavailable` | Message shown while the app is not answering. |

Responses are streamed (SSE) and WebSockets pass through.

## Library

For apps with special needs, import `github.com/ValentinDoche/gateway-fygoos`:

- `gateway.Serve(ctx, handler, socket, settings)`: socket + port handling around any handler (OpenSpeedTest uses it with its own server).
- `gateway.Proxy{...}.Handler()`: the proxy, with `Scripts` and a `ModifyResponse` hook.
- `gateway.ThemeScript(storage)`: the theme script.

## Use in a package

Pin it as a Go tool in the package's `src/go.mod` (Go 1.24+), so `go mod tidy` keeps it:

```bash
cd src && go get -tool github.com/ValentinDoche/gateway-fygoos/cmd/gateway@v1.0.0
```

and build it in `build.sh`:

```bash
(cd src && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags="-s -w" -o ../package/app/bin/gateway-arm64 \
  github.com/ValentinDoche/gateway-fygoos/cmd/gateway)
```

A package with its own server imports the library instead (`go get github.com/ValentinDoche/gateway-fygoos@v1.0.0`).

## Develop

```bash
go test ./...
```

Releases are Git tags (`v1.2.3`); packages pin one in their `go.mod`.
