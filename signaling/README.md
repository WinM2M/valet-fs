# Signaling hub (Cloudflare Worker)

`worker.ts` is the session hub: it relays end-to-end encrypted frames between a
daemon and a vault and never sees vault contents. Tests:

```sh
node --experimental-strip-types worker.test.mjs
```

Secrets (TURN, APNs) are covered in the top-level README.

## Approve links

A one-shot `valetfs run` prints a link a person taps to approve the push on
their vault (spec: [`docs/approve-link.md`](../docs/approve-link.md)). The hub
serves three routes for it:

| Route | What it returns |
|---|---|
| `GET /.well-known/valetfs-hub` | `{"public_origin": "…"}`, the origin daemons put in links. |
| `GET /go/<session-id>` | A small self-contained landing page. Identical for every session id; the hub never looks the session up. |
| `GET /.well-known/apple-app-site-association` | Universal-link association for `/go/*`, only when `AASA_APP_IDS` is set; `404` otherwise. |

All app-specific behaviour comes from plain Worker vars. Every one is optional,
and `wrangler.toml` ships them empty, so an unconfigured hub names no app:

| Var | Example | Effect |
|---|---|---|
| `PUBLIC_ORIGIN` | `https://hub.example` | Canonical origin for links. Unset: the origin each request arrived on. Must be a bare `http(s)` origin; anything else is ignored. |
| `APP_SCHEME` | `myvault` | Custom URL scheme of a vault app. Set: the page shows an "Open in {APP_NAME}" button to `myvault://go?u=<encoded https link>`. Unset (or `http`, `https`, `javascript`, …): the page says "Open this link in your vault app" and offers a copy button. |
| `APP_NAME` | `My Vault` | Display name on that button. Unset: "your vault app". |
| `APP_STORE_URL` | `https://apps.apple.com/app/id000000000` | An `https` install link, shown as a second button when `APP_SCHEME` is set. |
| `AASA_APP_IDS` | `ABCDE12345.com.example.vault` | Comma-separated Apple app IDs (`TEAMID.bundle.id`) allowed to open `/go/*` as universal links. |

Set them per deployment without committing them:

```sh
cd signaling
wrangler deploy \
  --var PUBLIC_ORIGIN:https://hub.example \
  --var APP_SCHEME:myvault \
  --var APP_NAME:"My Vault" \
  --var APP_STORE_URL:https://apps.apple.com/app/id000000000 \
  --var AASA_APP_IDS:ABCDE12345.com.example.vault
```

Note that `wrangler deploy` replaces the Worker's vars with what the deploy
supplies, so values set only in the dashboard are reset to the empty defaults
in `wrangler.toml` on the next plain deploy. Pass them on every deploy (or keep
a deployment-local copy of `wrangler.toml`).

The landing page has no external assets, uses a per-response CSP nonce for its
inline style and script, and is sent with `no-store`, `no-referrer`,
`nosniff` and `frame-ancestors 'none'`.
