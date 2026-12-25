# gateway-fygoos

[![Support me on Ko-fi](https://img.shields.io/badge/Ko--fi-Support_me-2EA44F?logo=kofi&logoColor=white)](https://ko-fi.com/valentindoche/donate)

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
| `-hide-prefix` | For apps with base URL = prefix: on the TCP port, a request without the prefix gets an answer without it, so the address stays `http://<NAS>:<port>/`. Not with `-strip-prefix`. |
| `-hide-prefix-in path` | With `-hide-prefix`: pattern for a script or JSON file that holds the base URL, without the prefix, e.g. `/initialize.json` or `"/assets/*.js"`. Repeatable. |
| `-theme` | Make the app's auto/system theme follow the FygoOS theme, live. |
| `-theme-storage key=value` | With `-theme`: localStorage default for apps that keep the theme mode there (qui: `theme=system`). Repeatable. |
| `-inject file.js` | Load an app-specific script first in every page. Repeatable. |
| `-unavailable` | Message (HTTP 502) shown while the gateway cannot connect to the app. A page opened in the browser shows it and reloads by itself every 5 seconds until the app answers; other requests get plain text. |
| `-csp off\|report\|enforce` | Content-Security-Policy on the app's responses: `script-src 'self'` plus hashes of the page's inline scripts, `object-src 'none'`, `base-uri 'self'`. Violations are logged. Default `off`. |
| `-csp-extra "directive sources"` | Add to the policy, e.g. `"worker-src 'self' blob:"`. Repeatable. |
| `-host-from-origin` | For apps whose CSRF check compares `Origin`/`Referer` with `Host` (qBittorrent): FygoOS drops its port from `Host`, so on the socket the gateway takes `host:port` from `Origin`/`Referer` when the host name matches, for `Host` and `X-Forwarded-Host`. See the docs. |
| `-loopback-peer-as ip` | For apps with a "no login for localhost" or "local addresses" setting (qBittorrent, Sonarr, Radarr, Prowlarr): requests from programs that connect to the TCP port through a loopback address (`127.0.0.1`, `::1`) reach the app with this client address instead (use `192.0.2.1`), in `X-Forwarded-For`/`X-Real-IP`. The app must trust the gateway as its reverse proxy. See the docs for what it does not cover. |
| `-log-headers N` | Debugging: log the headers of the first N requests, credentials and query strings hidden. |

Responses are streamed (SSE) and WebSockets pass through.

With `-hide-prefix`, the gateway removes the prefix from redirects, cookie paths, HTML pages (not the values of their form fields) and the files named with `-hide-prefix-in`. Other answers keep it, and prefixed addresses still work on the port. The package must also set the `url` of its new-tab desktop entry to `/`.

Requests with the prefix and the FygoOS window are answered as before, with two exceptions:

- when the app deletes a cookie whose path is the prefix or below it, as many apps do to sign out, the gateway deletes it both with and without the prefix;
- for the window, only the first cookie of each name is passed to the app (v1.4.1 or later), so an old login cookie from the short address does not keep the window on the login page. This relies on the cookies reaching the gateway in the order the browser sends them, the one of the prefix first.

The cost: the app's login cookie is set on `/`, and cookies ignore ports, so the browser also sends it to the other services on the same host name. Two apps with the same cookie name overwrite each other's cookie. An app that sends its own Content-Security-Policy with script hashes may not fit. See the [docs](https://htmlpreview.github.io/?https://github.com/ValentinDoche/gateway-fygoos/blob/main/docs/index.html#hide-prefix) for the limits.

## Security

Through the FygoOS gateway the app runs on the FygoOS origin: an XSS in the app can act as the logged-in FygoOS user. `-csp` reduces that risk; for apps showing third-party content, a separate origin (new tab on the external port, or a reverse proxy subdomain with HTTPS) is safer. The gateway also:

- drops the `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP` and `True-Client-IP` headers sent by clients; on the TCP port it sets `X-Forwarded-For`/`X-Real-IP` to the peer (programs that connect through a loopback address: to the `-loopback-peer-as` address, if set) and removes `X-Trim-*` (FygoOS identity headers), on the socket it keeps `X-Trim-*`, `X-Forwarded-For`/`Host`/`Proto` and `X-Real-IP` from FygoOS;
- refuses requests whose method does not take a body (GET, HEAD) with 400 when they carry one;
- limits cookies set for `/` on the socket to the prefix;
- times out slow request headers (10 s) and idle connections (120 s), caps the TCP port at 512 connections, and closes every connection, WebSockets included, when the port changes or is turned off.

Details: [docs/index.html](https://htmlpreview.github.io/?https://github.com/ValentinDoche/gateway-fygoos/blob/main/docs/index.html#security).

## Library

For apps with special needs, import `github.com/ValentinDoche/gateway-fygoos`:

- `gateway.Serve(ctx, handler, socket, settings)`: socket + port handling around any handler (OpenSpeedTest uses it with its own server). `gateway.FromSocket(r)` tells which listener a request came from, `gateway.PeerUID(r)` which local user connected to the socket.
- `gateway.Proxy{...}.Handler()`: the proxy, with `Scripts`, `CSP`/`CSPExtra`, `HidePrefix`/`HidePrefixIn` and a `ModifyResponse` hook.
- `gateway.ThemeScript(storage)`: the theme script.

## Use in a package

Pin it as a Go tool in the package's `src/go.mod` (Go 1.24+), so `go mod tidy` keeps it:

```bash
cd src && go get -tool github.com/ValentinDoche/gateway-fygoos/cmd/gateway@v1.1.3
```

and build it in `build.sh`:

```bash
(cd src && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags="-s -w" -o ../package/app/bin/gateway-arm64 \
  github.com/ValentinDoche/gateway-fygoos/cmd/gateway)
```

A package with its own server imports the library instead (`go get github.com/ValentinDoche/gateway-fygoos@v1.1.3`).

## Develop

```bash
go test ./...
```

Releases are Git tags (`v1.2.3`); packages pin one in their `go.mod`.
