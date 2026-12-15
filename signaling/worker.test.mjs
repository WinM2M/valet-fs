// Regression tests for the SessionHub Durable Object.
//
// Run with:  node --experimental-strip-types worker.test.mjs
//
// These exist because the hub is the one component that is reachable by anyone
// on the internet who learns a session id, and it had two endpoints (delete,
// claim) that took no credential at all.

import assert from "node:assert";
import { SessionHub, tokenEqual } from "./worker.ts";

/** Minimal DurableObjectState stand-in: storage + no live sockets. */
function fakeState() {
  const map = new Map();
  return {
    storage: {
      async get(k) { return map.get(k); },
      async put(k, v) { map.set(k, v); },
      async deleteAll() { map.clear(); },
    },
    getWebSockets() { return []; },
    getTags() { return []; },
    acceptWebSocket() {},
    _map: map,
  };
}

const url = (action) => `https://do/?do=${action}`;

async function create(hub, pub = "PUB", versions = [1], claimSecret = "") {
  const r = await hub.fetch(new Request(url("create"), {
    method: "POST", body: JSON.stringify({ pub, versions, claim_secret: claimSecret }),
  }));
  return (await r.json()).daemon_token;
}

function claimReq(secret) {
  const headers = secret === undefined ? {} : { "X-Valet-Claim-Secret": secret };
  return new Request(url("claim"), { method: "POST", headers });
}

async function del(hub, token) {
  const headers = token === undefined ? {} : { "X-Valet-Role-Token": token };
  return hub.fetch(new Request(url("delete"), { method: "POST", headers }));
}

let passed = 0;
async function test(name, fn) {
  await fn();
  console.log(`  ok  ${name}`);
  passed++;
}

// --- delete authorisation -------------------------------------------------

await test("delete with no token is refused", async () => {
  const st = fakeState();
  const hub = new SessionHub(st);
  await create(hub);
  assert.strictEqual((await del(hub)).status, 403);
  assert.ok(st._map.has("daemon_token"), "session must survive a refused delete");
});

await test("delete with a wrong token is refused", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub);
  assert.strictEqual((await del(hub, "0".repeat(48))).status, 403);
});

await test("delete with the daemon token succeeds and wipes storage", async () => {
  const st = fakeState();
  const hub = new SessionHub(st);
  const tok = await create(hub);
  assert.strictEqual((await del(hub, tok)).status, 204);
  assert.strictEqual(st._map.size, 0, "storage must be cleared");
});

await test("delete with the vault token succeeds", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub);
  const claim = await hub.fetch(new Request(url("claim"), { method: "POST" }));
  const { controller_token } = await claim.json();
  assert.ok(controller_token, "claim must issue a controller token");
  assert.strictEqual((await del(hub, controller_token)).status, 204);
});

await test("delete on a never-provisioned session stays idempotent", async () => {
  const hub = new SessionHub(fakeState());
  assert.strictEqual((await del(hub)).status, 204);
});

// --- behaviour that must not regress -------------------------------------

await test("claim returns the daemon pubkey and is stable across calls", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub, "DAEMONPUB");
  const a = await (await hub.fetch(new Request(url("claim"), { method: "POST" }))).json();
  const b = await (await hub.fetch(new Request(url("claim"), { method: "POST" }))).json();
  assert.strictEqual(a.daemon_pub, "DAEMONPUB");
  assert.strictEqual(a.controller_token, b.controller_token);
});

await test("setpub is first-writer-wins and needs the daemon token", async () => {
  const hub = new SessionHub(fakeState());
  const tok = await create(hub, "");
  const put = (pub, t) => hub.fetch(new Request(url("setpub"), {
    method: "POST",
    headers: t === undefined ? {} : { "X-Valet-Role-Token": t },
    body: JSON.stringify({ pub }),
  }));
  assert.strictEqual((await put("P1")).status, 403, "no token must be refused");
  assert.strictEqual((await put("P1", tok)).status, 204);
  assert.strictEqual((await put("P2", tok)).status, 409, "pubkey must be immutable");
});

await test("tokenEqual rejects mismatched and empty inputs", () => {
  assert.ok(tokenEqual("abc", "abc"));
  assert.ok(!tokenEqual("abc", "abd"));
  assert.ok(!tokenEqual("abc", "abcd"));
  assert.ok(!tokenEqual("", ""));
});


// --- presence forgery -----------------------------------------------------

import { isKeepalive, isSystemFrame } from "./worker.ts";

await test("forged presence frames are never relayed", async () => {
  const forged = [
    '{"sys":"peer_offline","role":"vault"}',
    '{"sys":"peer_online","role":"vault"}',
    '{"sys":"ka"}',
    '{"role":"vault","sys":"peer_offline"}',   // key order is the sender's choice
    '{"pad":"aaaaaaaaaaaaaaaa","sys":"peer_offline"}', // padding buys nothing
    '{"sys":null}',
    '{"SYS":"peer_offline","ROLE":"vault"}',     // Go's decoder ignores key case
    '{"Sys":"peer_offline","role":"vault"}',
    '{"\u017fys":"peer_offline","role":"vault"}', // long s folds to s
  ];
  for (const f of forged) {
    assert.ok(isSystemFrame(f), `relayed a forged frame: ${f}`);
    assert.ok(isSystemFrame(new TextEncoder().encode(f).buffer),
      `relayed a forged binary frame: ${f}`);
  }

  const app = [
    '{"v":1,"type":"REQ","method":"STATUS"}',
    '{"enc":"YmFzZTY0"}',
    '{"kx":"hello","pub":"AAAA"}',
    "not json at all",
    "",
  ];
  for (const f of app) {
    assert.ok(!isSystemFrame(f), `dropped a legitimate frame: ${f}`);
  }
});

await test("the relay drops a peer's presence but passes app frames", async () => {
  const st = fakeState();
  const delivered = [];
  st.getWebSockets = (role) => (role === "vault" ? [{ send: (m) => delivered.push(m) }] : []);
  st.getTags = () => ["daemon"];
  const hub = new SessionHub(st);

  await hub.webSocketMessage({}, '{"sys":"peer_offline","role":"vault"}');
  assert.strictEqual(delivered.length, 0, "a forged presence frame reached the peer");

  await hub.webSocketMessage({}, '{"enc":"YmFzZTY0"}');
  assert.strictEqual(delivered.length, 1, "a legitimate app frame was dropped");
});

// --- protocol versions ----------------------------------------------------

await test("claim relays the daemon's version list verbatim", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub, "PUB", [1, 2]);
  const claim = await (await hub.fetch(new Request(url("claim"), { method: "POST" }))).json();
  assert.deepStrictEqual(claim.versions, [1, 2]);
});

await test("a session with no version list claims cleanly", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub, "PUB", []);
  const claim = await (await hub.fetch(new Request(url("claim"), { method: "POST" }))).json();
  assert.deepStrictEqual(claim.versions, []);
});

await test("setpub can carry versions for a joining daemon", async () => {
  const hub = new SessionHub(fakeState());
  const tok = await create(hub, "", []);
  const r = await hub.fetch(new Request(url("setpub"), {
    method: "POST",
    headers: { "X-Valet-Role-Token": tok },
    body: JSON.stringify({ pub: "JOINED", versions: [1] }),
  }));
  assert.strictEqual(r.status, 204);
  const claim = await (await hub.fetch(new Request(url("claim"), { method: "POST" }))).json();
  assert.strictEqual(claim.daemon_pub, "JOINED");
  assert.deepStrictEqual(claim.versions, [1]);
});

// --- claim secret ---------------------------------------------------------
//
// The session id used to be the whole credential, and it is printed to a
// terminal, so it turns up in logs, screenshots and agent transcripts. These
// cover the credential that replaced it.

const SECRET = "s".repeat(43);

await test("a session with a claim secret cannot be claimed without it", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub, "PUB", [1], SECRET);
  assert.strictEqual((await hub.fetch(claimReq())).status, 403, "no secret");
  assert.strictEqual((await hub.fetch(claimReq(""))).status, 403, "empty secret");
  assert.strictEqual((await hub.fetch(claimReq("x".repeat(43)))).status, 403, "wrong secret");
});

await test("the right claim secret claims the session", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub, "PUB", [1], SECRET);
  const r = await hub.fetch(claimReq(SECRET));
  assert.strictEqual(r.status, 200);
  const body = await r.json();
  assert.ok(body.controller_token, "a token must be issued");
  assert.strictEqual(body.first_claim, true);
});

await test("a second claim is reported as not the first", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub, "PUB", [1], SECRET);
  const a = await (await hub.fetch(claimReq(SECRET))).json();
  const b = await (await hub.fetch(claimReq(SECRET))).json();
  // The token stays stable so the rightful owner can reconnect, but the second
  // caller is told a claim already happened — a photographed screen should not
  // pass unnoticed.
  assert.strictEqual(a.controller_token, b.controller_token);
  assert.strictEqual(b.first_claim, false);
  assert.ok(b.claimed_at > 0);
});

await test("the hub stores only a hash of the claim secret", async () => {
  const st = fakeState();
  const hub = new SessionHub(st);
  await create(hub, "PUB", [1], SECRET);
  const stored = [...st._map.values()].map(String);
  assert.ok(!stored.includes(SECRET), "the secret itself must never be stored");
  assert.ok(st._map.has("claim_hash"), "a hash must be stored");
  assert.strictEqual(st._map.get("claim_hash").length, 64);
});

await test("a legacy session with no claim secret still claims", async () => {
  const hub = new SessionHub(fakeState());
  await create(hub, "PUB", [1]);
  assert.strictEqual((await hub.fetch(claimReq())).status, 200);
});

await test("a newer socket replaces an older one for the same role", async () => {
  const st = fakeState();
  const hub = new SessionHub(st);
  await create(hub, "PUB", [1], SECRET);
  const { controller_token } = await (await hub.fetch(claimReq(SECRET))).json();

  const connect = (role, token) => hub.fetch(new Request(
    `https://do/?do=connect&role=${role}&token=${token}`, { method: "GET" }));

  // A stale vault socket must not block the real phone's return. Refusing the
  // newcomer meant a handset that lost signal locked itself out of its own
  // vault; the claim secret is what keeps an impostor out of this role.
  let closed = 0;
  st.getWebSockets = (role) => (role === "vault" ? [{ close: () => { closed += 1; } }] : []);
  await assert.rejects(
    () => connect("vault", controller_token),
    /WebSocketPair/,
    "a second vault connection must proceed, not be refused",
  );
  assert.strictEqual(closed, 1, "the stale socket must be closed, not left to linger");

  // Per role, not global: a daemon attaching must not disturb the vault.
  closed = 0;
  const daemonToken = await st.storage.get("daemon_token");
  await assert.rejects(() => connect("daemon", daemonToken), /WebSocketPair/);
  assert.strictEqual(closed, 0, "attaching one role must not close the other's socket");
});

// A daemon's keepalive is write-only, and a write to a half-open socket keeps
// succeeding — so it would believe it was connected while everything relayed to
// it vanished. Answering gives it something to miss.
await test("the hub answers a keepalive and relays nothing onward", async () => {
  assert.ok(isKeepalive('{"sys":"ka"}'));
  assert.ok(isKeepalive(new TextEncoder().encode('{"sys":"ka"}').buffer));
  for (const not of ['{"sys":"peer_online","role":"vault"}', '{"enc":"x"}', "nope", '{"sys":"kax"}']) {
    assert.ok(!isKeepalive(not), `should not be a keepalive: ${not}`);
  }

  const st = fakeState();
  const relayed = [];
  st.getWebSockets = (role) => (role === "vault" ? [{ send: (m) => relayed.push(m) }] : []);
  st.getTags = () => ["daemon"];
  const hub = new SessionHub(st);

  const answers = [];
  await hub.webSocketMessage({ send: (m) => answers.push(m) }, '{"sys":"ka"}');
  assert.deepStrictEqual(answers, ['{"sys":"ka_ack"}'], "the sender must get an answer");
  assert.strictEqual(relayed.length, 0, "a keepalive must never reach the peer");
});


// --- APNs silent wake -----------------------------------------------------
//
// The hub keeps the app's device token per session and, when a daemon
// connects, sends a background push so iOS wakes the app. These cover who may
// register, how many tokens are kept, how often the phone is woken, and that a
// token APNs has disowned is dropped. APNs itself is a mocked fetch.

import { generateKeyPairSync, verify } from "node:crypto";
import { resetApnsJwtCache, wakePayload, PUSH_TOKEN_CAP } from "./worker.ts";

const APNS_KEYS = generateKeyPairSync("ec", { namedCurve: "P-256" });
const P8 = APNS_KEYS.privateKey.export({ type: "pkcs8", format: "pem" });
const APNS_ENV = { APNS_KEY_P8: P8, APNS_KEY_ID: "KEYID12345", APNS_TEAM_ID: "2XP68H263H" };
const SID = "a".repeat(32);
const devTok = (n) => n.toString(16).padStart(2, "0").repeat(32);

/** A claimed session: returns {hub, st, vault}. */
async function claimed(env = APNS_ENV) {
  const st = fakeState();
  const hub = new SessionHub(st, env);
  await create(hub, "PUB", [1]);
  const { controller_token } = await (await hub.fetch(claimReq())).json();
  return { hub, st, vault: controller_token };
}

function pushReq(method, token, body) {
  const headers = token === undefined ? {} : { "X-Valet-Role-Token": token };
  return new Request(`https://do/?do=pushtoken&sid=${SID}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
}
const reg = (hub, tok, devToken, topic = "com.winm2m.valetfs") =>
  hub.fetch(pushReq("POST", tok, { platform: "ios", token: devToken, topic }));

/** Replace global fetch with an APNs stand-in for the duration of fn. */
async function withApns(respond, fn) {
  const real = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (u, init) => {
    calls.push({ url: String(u), init });
    const [status, reason] = respond(String(u), calls.length);
    return new Response(reason ? JSON.stringify({ reason }) : null, { status });
  };
  resetApnsJwtCache();
  try {
    await fn(calls);
  } finally {
    globalThis.fetch = real;
  }
}

await test("push-token: wrong or missing vault token is 403, unknown session is 404", async () => {
  const { hub, st } = await claimed();
  assert.strictEqual((await reg(hub, undefined, devTok(1))).status, 403);
  assert.strictEqual((await reg(hub, "0".repeat(48), devTok(1))).status, 403);
  const daemonToken = st._map.get("daemon_token");
  assert.strictEqual((await reg(hub, daemonToken, devTok(1))).status, 403, "the daemon token is not the vault's");
  const empty = new SessionHub(fakeState(), APNS_ENV);
  assert.strictEqual((await reg(empty, "x", devTok(1))).status, 404);
  // Created but never claimed: there is no vault token to present yet.
  const unclaimed = new SessionHub(fakeState(), APNS_ENV);
  await create(unclaimed);
  assert.strictEqual((await reg(unclaimed, "", devTok(1))).status, 403);
});

await test("push-token: register stores only token, topic and time", async () => {
  const { hub, st, vault } = await claimed();
  assert.strictEqual((await reg(hub, vault, devTok(1).toUpperCase())).status, 204);
  const list = st._map.get("push_tokens");
  assert.strictEqual(list.length, 1);
  assert.deepStrictEqual(Object.keys(list[0]).sort(), ["at", "platform", "token", "topic"]);
  assert.strictEqual(list[0].token, devTok(1), "tokens are normalised to lower-case hex");
});

await test("push-token: malformed requests are 400", async () => {
  const { hub, vault } = await claimed();
  assert.strictEqual((await reg(hub, vault, "not-hex")).status, 400);
  assert.strictEqual((await reg(hub, vault, devTok(1), "bad topic!")).status, 400);
  const android = await hub.fetch(pushReq("POST", vault, { platform: "android", token: devTok(1), topic: "x" }));
  assert.strictEqual(android.status, 400);
});

await test("push-token: duplicates collapse and the cap drops the oldest", async () => {
  const { hub, st, vault } = await claimed();
  await reg(hub, vault, devTok(1));
  await reg(hub, vault, devTok(1));
  assert.strictEqual(st._map.get("push_tokens").length, 1);
  for (let i = 2; i <= PUSH_TOKEN_CAP + 1; i++) await reg(hub, vault, devTok(i));
  const toks = st._map.get("push_tokens").map((p) => p.token);
  assert.strictEqual(toks.length, PUSH_TOKEN_CAP);
  assert.ok(!toks.includes(devTok(1)), "the oldest registration must go");
  // Re-registering refreshes a token so it is no longer the oldest.
  await reg(hub, vault, devTok(2));
  await reg(hub, vault, devTok(9));
  const after = st._map.get("push_tokens").map((p) => p.token);
  assert.ok(after.includes(devTok(2)) && !after.includes(devTok(3)));
});

await test("push-token: DELETE removes a token and needs the vault token", async () => {
  const { hub, st, vault } = await claimed();
  await reg(hub, vault, devTok(1));
  await reg(hub, vault, devTok(2));
  assert.strictEqual((await hub.fetch(pushReq("DELETE", "nope", { token: devTok(1) }))).status, 403);
  assert.strictEqual((await hub.fetch(pushReq("DELETE", vault, { token: devTok(1) }))).status, 204);
  assert.deepStrictEqual(st._map.get("push_tokens").map((p) => p.token), [devTok(2)]);
  assert.strictEqual((await hub.fetch(pushReq("DELETE", vault, { token: devTok(7) }))).status, 204, "idempotent");
});

await test("wake: a daemon connecting sends the exact background push", async () => {
  const { hub, st, vault } = await claimed();
  await reg(hub, vault, devTok(1));
  await withApns(() => [200], async (calls) => {
    // Drive the real connect path. Node has no WebSocketPair and refuses a 101
    // Response, so the upgrade itself fails here — after the wake is handed off.
    const pending = [];
    st.waitUntil = (p) => pending.push(p);
    globalThis.WebSocketPair = class { constructor() { this[0] = {}; this[1] = { send() {} }; } };
    const daemonToken = st._map.get("daemon_token");
    await hub.fetch(new Request(`https://do/?do=connect&role=daemon&token=${daemonToken}&sid=${SID}`))
      .catch(() => {});
    delete globalThis.WebSocketPair;
    assert.strictEqual(pending.length, 1, "the wake must be handed to waitUntil, not awaited");
    await Promise.all(pending);

    assert.strictEqual(calls.length, 1);
    const { url: u, init } = calls[0];
    assert.strictEqual(u, `https://api.push.apple.com/3/device/${devTok(1)}`);
    assert.strictEqual(init.headers["apns-push-type"], "background");
    assert.strictEqual(init.headers["apns-priority"], "5");
    assert.strictEqual(init.headers["apns-topic"], "com.winm2m.valetfs");
    assert.match(init.headers.authorization, /^bearer [\w-]+\.[\w-]+\.[\w-]+$/);
    assert.strictEqual(init.body,
      `{"aps":{"content-available":1},"valetfs":{"sid":"${SID}","t":"daemon_joined"}}`);
    assert.strictEqual(init.body, wakePayload(SID));
    const [h, c] = init.headers.authorization.slice(7).split(".")
      .slice(0, 2).map((x) => JSON.parse(Buffer.from(x, "base64url").toString()));
    assert.deepStrictEqual(h, { alg: "ES256", kid: "KEYID12345" });
    assert.strictEqual(c.iss, "2XP68H263H");
    const [hh, cc, sig] = init.headers.authorization.slice(7).split(".");
    assert.ok(verify("sha256", Buffer.from(`${hh}.${cc}`),
      { key: APNS_KEYS.publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(sig, "base64url")),
      "the provider token must carry a valid ES256 signature");
  });
});

await test("wake: a vault connecting does not push", async () => {
  const { hub, st, vault } = await claimed();
  await reg(hub, vault, devTok(1));
  await withApns(() => [200], async (calls) => {
    const pending = [];
    st.waitUntil = (p) => pending.push(p);
    await hub.fetch(new Request(`https://do/?do=connect&role=vault&token=${vault}&sid=${SID}`)).catch(() => {});
    await Promise.all(pending);
    assert.strictEqual(calls.length, 0);
  });
});

await test("wake: at most one per session per 15 s", async () => {
  const { hub, vault } = await claimed();
  await reg(hub, vault, devTok(1));
  hub.sid = SID;
  await withApns(() => [200], async (calls) => {
    const t0 = 1_000_000_000_000;
    await hub.wakeVault(t0);
    await hub.wakeVault(t0 + 1_000);
    await hub.wakeVault(t0 + 14_999);
    assert.strictEqual(calls.length, 1, "repeat joins inside the window must not push");
    await hub.wakeVault(t0 + 15_000);
    assert.strictEqual(calls.length, 2);
  });
});

await test("wake: 410 and 400 BadDeviceToken drop the token, other errors keep it", async () => {
  const { hub, st, vault } = await claimed();
  for (let i = 1; i <= 4; i++) await reg(hub, vault, devTok(i));
  hub.sid = SID;
  const byTok = {
    [devTok(1)]: [410, "Unregistered"],
    [devTok(2)]: [400, "BadDeviceToken"],
    [devTok(3)]: [400, "BadTopic"],
    [devTok(4)]: [500, "InternalServerError"],
  };
  await withApns((u) => byTok[u.split("/").pop()], async (calls) => {
    await hub.wakeVault();
    assert.strictEqual(calls.length, 4, "every registered phone is woken");
  });
  assert.deepStrictEqual(st._map.get("push_tokens").map((p) => p.token), [devTok(3), devTok(4)]);
});

await test("wake: off without APNs secrets, and never throws on a network error", async () => {
  const { hub, vault } = await claimed({ APNS_KEY_ID: "K", APNS_TEAM_ID: "T" }); // no key
  await reg(hub, vault, devTok(1));
  hub.sid = SID;
  await withApns(() => [200], async (calls) => {
    await hub.wakeVault();
    assert.strictEqual(calls.length, 0, "no secrets, no push");
  });
  const live = await claimed();
  await reg(live.hub, live.vault, devTok(1));
  live.hub.sid = SID;
  const real = globalThis.fetch;
  globalThis.fetch = async () => { throw new TypeError("network down"); };
  try {
    await live.hub.wakeVault(); // must resolve
  } finally {
    globalThis.fetch = real;
  }
});

await test("wake: the provider token is cached between pushes", async () => {
  const { hub, vault } = await claimed();
  await reg(hub, vault, devTok(1));
  hub.sid = SID;
  await withApns(() => [200], async (calls) => {
    const t0 = 2_000_000_000_000;
    await hub.wakeVault(t0);
    await hub.wakeVault(t0 + 20_000);
    assert.strictEqual(calls[0].init.headers.authorization, calls[1].init.headers.authorization);
  });
});

await test("deleting the session also forgets its push tokens", async () => {
  const { hub, st, vault } = await claimed();
  await reg(hub, vault, devTok(1));
  assert.strictEqual((await del(hub, vault)).status, 204);
  assert.ok(!st._map.has("push_tokens"));
});


// --- approve links --------------------------------------------------------
//
// docs/approve-link.md. The hub only says which origin to use and serves a
// landing page; it never looks the session up, and names no app unless the
// deployment configures one.

import worker, { approveRoutes, publicOrigin, aasaBody } from "./worker.ts";

const HUB = "https://old-name.example";
const get = (path, env = {}) => worker.fetch(new Request(HUB + path), env);
const SESSION = "0123456789abcdef0123456789abcdef";

await test("well-known reports PUBLIC_ORIGIN, else the request origin", async () => {
  let r = await get("/.well-known/valetfs-hub");
  assert.strictEqual(r.status, 200);
  assert.deepStrictEqual(await r.json(), { public_origin: HUB });
  r = await get("/.well-known/valetfs-hub", { PUBLIC_ORIGIN: "https://hub.example/" });
  assert.deepStrictEqual(await r.json(), { public_origin: "https://hub.example" });
  // Not a bare origin: ignored rather than half-used.
  for (const bad of ["https://hub.example/path", "ftp://hub.example", "nonsense"]) {
    assert.strictEqual(publicOrigin(new Request(HUB + "/"), { PUBLIC_ORIGIN: bad }), HUB, bad);
  }
});

await test("go page is neutral when no app is configured", async () => {
  const r = await get(`/go/${SESSION}?d=abcdefgh`);
  assert.strictEqual(r.status, 200);
  assert.match(r.headers.get("content-type"), /^text\/html/);
  const html = await r.text();
  assert.ok(html.includes("Open this link in your vault app"));
  assert.ok(html.includes(`${HUB}/go/${SESSION}?d=abcdefgh`), "the page shows the link to copy");
  assert.ok(html.includes('id="copy"'), "copy button");
  assert.ok(!/Open in /.test(html), "no app button without APP_SCHEME");
  assert.ok(!/valetfs|ValetFS/.test(html), "names no app or product");
  assert.ok(!/https?:\/\/(?!old-name\.example)/.test(html.replace(/<code[\s\S]*?<\/code>/, "")), "no external assets");
});

await test("go page security headers", async () => {
  const r = await get(`/go/${SESSION}`);
  const csp = r.headers.get("content-security-policy") || "";
  assert.ok(csp.includes("default-src 'none'"));
  assert.ok(csp.includes("frame-ancestors 'none'"));
  assert.strictEqual(r.headers.get("x-content-type-options"), "nosniff");
  assert.strictEqual(r.headers.get("referrer-policy"), "no-referrer");
  assert.strictEqual(r.headers.get("cache-control"), "no-store");
  // Every inline style/script carries the per-response nonce.
  const nonce = /'nonce-([0-9a-f]+)'/.exec(csp)[1];
  const html = await r.text();
  for (const tag of html.match(/<(style|script)\b[^>]*>/g)) assert.ok(tag.includes(`nonce="${nonce}"`), tag);
});

await test("go page with an app configured links into it with the full https link", async () => {
  const env = {
    APP_SCHEME: "myvault", APP_NAME: "My Vault", APP_STORE_URL: "https://store.example/app/1",
    PUBLIC_ORIGIN: "https://hub.example",
  };
  const html = await (await get(`/go/${SESSION}?d=abcdefgh`, env)).text();
  const want = `myvault://go?u=${encodeURIComponent(`https://hub.example/go/${SESSION}?d=abcdefgh`)}`;
  assert.ok(html.includes(`href="${want}"`), "open button carries the canonical link");
  assert.ok(html.includes("Open in My Vault"));
  assert.ok(html.includes('href="https://store.example/app/1"'));
  // No store URL: no store button.
  const noStore = await (await get(`/go/${SESSION}`, { APP_SCHEME: "myvault" })).text();
  assert.ok(noStore.includes("Open in your vault app"));
  assert.ok(!noStore.includes("store.example"));
});

await test("go page refuses unsafe app config and never reflects markup", async () => {
  for (const s of ["javascript", "https", "bad scheme", "x\"><script>"]) {
    const html = await (await get(`/go/${SESSION}`, { APP_SCHEME: s })).text();
    assert.ok(!html.includes("Open in"), `scheme ${s} must be ignored`);
  }
  const html = await (await get(`/go/${SESSION}`, {
    APP_SCHEME: "v", APP_NAME: "<b>x</b>", APP_STORE_URL: "javascript:alert(1)",
  })).text();
  assert.ok(html.includes("Open in &lt;b&gt;x&lt;/b&gt;"));
  assert.ok(!html.includes("javascript:alert"));
  // A malformed d is dropped, not echoed.
  const d = await (await get(`/go/${SESSION}?d=%3Cscript%3E`)).text();
  assert.ok(!d.includes("<script>alert") && !d.includes("?d=%3C") && !d.includes("?d=<"));
});

await test("go page is the same for any session id and never touches storage", async () => {
  // env has no KV or DO bindings: a lookup would throw.
  const a = await (await get(`/go/${SESSION}`)).text();
  const b = await (await get(`/go/${"f".repeat(32)}`)).text();
  const strip = (h) => h.replace(/[0-9a-f]{32}/g, "X");
  assert.strictEqual(strip(a), strip(b));
  assert.strictEqual((await get("/go/bad%20id")).status, 404);
});

await test("apple-app-site-association only when AASA_APP_IDS is set", async () => {
  assert.strictEqual((await get("/.well-known/apple-app-site-association")).status, 404);
  const r = await get("/.well-known/apple-app-site-association", { AASA_APP_IDS: "ABCDE12345.com.example.vault, junk" });
  assert.strictEqual(r.status, 200);
  const body = await r.json();
  assert.deepStrictEqual(body.applinks.details[0].appIDs, ["ABCDE12345.com.example.vault"]);
  assert.deepStrictEqual(body.applinks.details[0].components[0]["/"], "/go/*");
  assert.strictEqual(aasaBody({ AASA_APP_IDS: "" }), null);
});

await test("approve routes leave every other request alone", () => {
  assert.strictEqual(approveRoutes(new Request(HUB + "/ws/sessions", { method: "POST" }), {}), null);
  assert.strictEqual(approveRoutes(new Request(HUB + "/go/x", { method: "POST" }), {}), null);
  assert.strictEqual(approveRoutes(new Request(HUB + "/sessions/abc/offer"), {}), null);
});

console.log(`\nSessionHub: ${passed}/${passed} 통과`);
