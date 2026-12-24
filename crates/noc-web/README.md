HTTP adapter for the hub: client allowlist guard (IPv4-mapped peers handled), token-protected ingest, login with a signed session cookie, snapshot, events and SSE stream, and the embedded web UI from web/. Build it with router(); serve with into_make_service_with_connect_info::<SocketAddr>() so the guard can see the peer address.

## Web UI

The UI lives in `web/` at the repository root and is compiled into the binary with `rust-embed`
(`src/assets.rs`; `web/test/` and `web/package.json` are excluded). Only `/` (index) and `/login`
are served as HTML; everything else is a static asset. There is no build step and no bundler:
plain ES modules under a `default-src 'self'` CSP (no inline script; inline style attributes are allowed for uPlot and CSS variables), vendored uPlot and self-hosted fonts.

| Path | Contents |
|---|---|
| `web/index.html`, `web/app.js`, `web/app.css` | Shell: sidebar, topbar (title, live state, clock, theme and language toggles), boot, router, re-render/patch loop |
| `web/login.html`, `web/login.js` | Login page (posts the key, gets the session cookie) |
| `web/pages/<page>.js` | One module per page: `overview hosts host events alerts services security network`. Contract: `render`/`mount`/`title` (header of `web/app.js`) |
| `web/components/` | `ui.js` (pills, meters, tables, issue rows, copy buttons), `chart.js` (uPlot wrapper), `configure.js` (host actions: firewall, sharing, port forwards, confirm dialog) |
| `web/lib/` | Pure helpers: `dom` (escaping `h` template), `fmt`, `store` (state + selectors), `sse`, `router`, `i18n`, `hints`, `chart-data`, `range`, `patch`, `actions` (host-action forms, summaries, step lines) |
| `web/i18n/en.json`, `id.json` | UI strings (English, Indonesian); keys must stay in parity |
| `web/vendor/` | uPlot (MIT, `LICENSE`) |
| `web/fonts/` | Inter, JetBrains Mono (`OFL.txt`) |
| `web/test/` | `node:test` unit tests |

Tests (Node 22; pass the files, the bare directory form fails on Node 22):

```sh
node --test web/test/*.test.js
cargo test -p noc-web
```

Screenshots of a running hub: `scripts/ui-shot.sh <base-url> <out-dir>` (headless Chrome; reads
the login key from `$NOC_KEY_FILE`; see the script header). Write the output outside the repo.
