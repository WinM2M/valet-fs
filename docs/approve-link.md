# Approve links

Status: v0.7.1. This is an open specification: any vault implementation can
handle these links, and nothing in it names a particular app.

A one-shot `valetfs run` waits for a vault to push the keys it needs. An
approve link is how the person who holds the vault learns that a run is waiting
and gets to it in one tap, instead of opening their vault app on their own and
finding the request.

```
run: waiting up to 2m0s for fs:/keys/aws.env
run: approve on your vault: https://hub.example/go/0123456789abcdef0123456789abcdef?d=k3fz8qab
...
run: received a push (manual)
```

## 1. Link format

```
https://<public-origin>/go/<session-id>?d=<daemon-fingerprint-prefix>
```

| Part | Value |
|---|---|
| `<public-origin>` | The origin the hub asks links to use: `public_origin` from `GET /.well-known/valetfs-hub` (§3). If the hub does not answer, the origin of the hub URL the daemon joined. Scheme and host only, no trailing slash. |
| `<session-id>` | The hub session id the daemon joined, the same id the vault already holds for this session (it is in the connection key). Path-escaped. |
| `d` | The first eight characters of the daemon's identity fingerprint, in the form the CLI prints at startup (`Daemon identity fingerprint: ABCD-EFGH-IJKL-MNOP`), with the dashes removed and lowercased: `abcdefgh`. |

The fingerprint is computed from the daemon's 32-byte Noise (protocol v2)
static public key:

```
fp     = base32(sha256(daemon_static_pub)[0:10])   # RFC 4648 alphabet, no padding, 16 chars
d      = lowercase(fp[0:8])                        # alphabet a-z, 2-7 — not hex
```

**The link carries no secret.** It is not a credential and grants nothing; it
only tells a vault which of the sessions it already holds is asking. Anyone who
sees it learns a session id and a fingerprint prefix, neither of which lets
them join the session or read the vault.

### Landing page

If the link is opened in a browser instead of a vault app, the hub serves a
static page (`GET /go/<session-id>`). The page is the same for every session id:
the hub never looks the session up, so the page reveals nothing about whether
the session exists. Depending on the hub's configuration (see
`signaling/README.md`) it offers either:

- an "Open in {app}" button to `{scheme}://go?u=<percent-encoded full https link, including ?d=>`,
  plus an install button when the operator configured one; or
- neutral text, "Open this link in your vault app", with a copy button.

A vault app that registers a custom scheme therefore receives either the
`https://` link itself (as a universal / app link) or `{scheme}://go?u=…`; in
the second case it decodes `u` and handles the result as the `https://` link.

## 2. What a vault must do

A vault that opens an approve link:

1. **Only acts on a session it already holds.** Match `<session-id>` against
   the sessions it created or joined. No match: show that the request is
   unknown and do nothing else. A link never creates, joins or claims a session.
2. **Connects over the normal end-to-end channel** for that session, exactly as
   for any push. The link does not change how the vault reaches the daemon.
3. **Checks the daemon's fingerprint.** Compute the fingerprint (§1) of the
   static key the daemon authenticated with on that channel. It must start with
   `d`. If it does not, refuse and push nothing: the link names a different
   daemon from the one answering.
4. **Shows who asks and what for.** Send `STATUS`. In a one-shot run it has
   `mode: "run"` and a `run` object:
   - `waiting_for`: the vault paths the run waits for, in manifest form
     (`/keys/aws.env`). **Empty means the whole vault** — the run waits for the
     first push of anything, so show it as "the whole vault", not as nothing.
   - `wait_any`: true if any one of `waiting_for` ends the wait.
   - `deadline_ms`: when the run gives up (Unix milliseconds).
   - `approve_url`: the link the run printed, so the vault can confirm it is
     looking at the same request.
   Show these together with however the vault already identifies this session
   or daemon to the person.
5. **Requires the person's approval** (for example a biometric prompt) before
   pushing, unless the person has turned on auto-approve for this session.

## 3. Hub endpoint

```
GET /.well-known/valetfs-hub
200 {"public_origin": "https://hub.example"}
```

`public_origin` is the hub's configured canonical origin, or the origin of the
request when none is configured. Daemons call it once per run to build the
link, so sessions that joined through an older hostname still print the
canonical one. A daemon accepts only a bare `http(s)` origin and accepts plain
`http` only from a hub it reached over plain `http`; otherwise it falls back to
the hub URL it joined.

## 4. Reporting manual or automatic pushes

The daemon tells whoever started the run whether the keys came by the person's
approval or automatically. Only the vault knows, so it says so in the push
itself, with an optional `pushed_by` param on the existing push RPCs:

```json
{"method": "WRITE",  "params": {"path": "/keys/aws.env", "content_b64": "…", "pushed_by": "manual"}}
{"method": "BUNDLE", "params": {"enc": "gzip", "xfer": "…", "seq": 0, "last": true, "data_b64": "…", "pushed_by": "manual"}}
```

| Value | Meaning |
|---|---|
| `"manual"` | The person approved this push (a tap, a biometric prompt). |
| `"auto"` | The vault pushed without asking (an auto-approve setting, or a push started from a background wake). |

Rules:

- A vault puts the same value on **every** `WRITE` and **every** `BUNDLE` chunk
  of one push.
- Absent, empty, or any other value means `unknown`. Vaults that predate this
  field keep working, and daemons that predate it ignore the param (params are
  an open map).
- The daemon records the value before the pushed files land, so a run never
  sees the data without knowing how it came.

The daemon reports it in two places:

- on stderr, once the wait is over:
  `run: received a push (manual)`, `(auto-approve)` or `(unknown)`;
- in `STATUS`, as `run.pushed_by`: `"manual"`, `"auto"` or `"unknown"`
  (`"unknown"` until a push arrives).

## 5. For agents

When `valetfs run` prints `run: approve on your vault: <url>`, show that URL to
the person as a link right away, say which keys the run asked for (the
`--wait-for` paths, or "the whole vault" when there are none), and do not wait
silently. When the run continues, say whether the keys came by the person's
approval (`manual`) or by auto-approve.

The link can be known before the run starts: the session id is in the
connection key, the fingerprint is that of the identity in `--resume-key-file`,
and the origin is what the hub publishes. `valetfs run ... --print-approve-url`
(v0.7.1) works it out that way, prints it on stdout and exits without joining.
An agent that starts `run` in the background, and so cannot read its output
while it waits, should print the link first, show it, and then start the run.
