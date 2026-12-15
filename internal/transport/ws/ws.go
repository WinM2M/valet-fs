// Package ws implements transport.Conn over a WebSocket connection to a session
// hub (the Cloudflare Durable Object in production, or the Go internal/hub in
// tests/self-host). Both the daemon and the vault connect OUTBOUND to the hub,
// which removes the NAT-traversal/TURN problems of the WebRTC path.
package ws

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"

	"github.com/anomalyco/valet-fs/internal/rpc"
)

// allowInsecure permits a plaintext hub on a non-loopback host. Off by default.
var allowInsecure bool

// SetAllowInsecure opts in to talking to a hub over plain HTTP. Only a
// deliberate choice should turn this on; see checkHubURL for what it costs.
func SetAllowInsecure(v bool) { allowInsecure = v }

// checkHubURL refuses a hub address that would put the session token on the
// wire in the clear. The token is carried in the /ws/connect query string, and
// whoever reads it can join the session as that role — as the vault, that means
// reading the entire vault with MANIFEST and PULL.
//
// Loopback is exempt: `valetfs hub` and the tests run there, and there is no
// network to eavesdrop on.
func checkHubURL(hubURL string) error {
	u, err := url.Parse(hubURL)
	if err != nil {
		return fmt.Errorf("hub url %q: %w", hubURL, err)
	}
	switch u.Scheme {
	case "https", "wss":
		return nil
	case "http", "ws":
	default:
		return fmt.Errorf("hub url %q: unsupported scheme %q", hubURL, u.Scheme)
	}
	if host := u.Hostname(); host == "localhost" {
		return nil
	} else if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	if allowInsecure {
		return nil
	}
	return fmt.Errorf("refusing to reach hub %s over plain HTTP: the session token "+
		"travels in the URL, and anyone who reads it can join as the vault and pull "+
		"every secret (use https, or pass --insecure-signaling to accept the risk)", hubURL)
}

// Conn adapts a websocket.Conn to the transport.Conn interface.
type Conn struct {
	ws *websocket.Conn

	sid   string // session id (daemon role, for reconnect)
	token string // daemon role token (for reconnect)

	mu        sync.Mutex
	onData    func([]byte)
	onOpen    func()
	onClose   func()
	started   bool
	done      chan struct{}
	closeOnce sync.Once
	// lastRead is when a frame last arrived. The keepalive below only writes,
	// and a write to a half-open socket keeps succeeding, so without watching
	// what comes back a daemon can believe it is connected indefinitely while
	// every frame relayed to it disappears. That is not hypothetical: a hub
	// redeploy severed the link twice, and the second time no close ever
	// reached the daemon — it sat there holding secrets nobody could get to,
	// with the hub still reporting it online.
	lastRead time.Time
}

// readSilenceLimit is how long the hub may say nothing before this connection is
// treated as dead. The hub relays presence and the peer's traffic, and the
// keepalive round trip below guarantees something well inside this window; a
// gap this long means the socket is not really there.
const readSilenceLimit = 90 * time.Second

// OnData registers the inbound-frame callback.
func (c *Conn) OnData(f func([]byte)) { c.mu.Lock(); c.onData = f; c.mu.Unlock() }

// OnOpen registers the open callback (fired by Start).
func (c *Conn) OnOpen(f func()) { c.mu.Lock(); c.onOpen = f; c.mu.Unlock() }

// OnClose registers the close callback.
func (c *Conn) OnClose(f func()) { c.mu.Lock(); c.onClose = f; c.mu.Unlock() }

// Send transmits one frame.
func (c *Conn) Send(b []byte) error { return websocket.Message.Send(c.ws, b) }

// Close tears the socket down.
func (c *Conn) Close() error { c.stop(); return c.ws.Close() }

// stop signals background goroutines (keepalive) to exit, once.
func (c *Conn) stop() {
	c.closeOnce.Do(func() {
		if c.done != nil {
			close(c.done)
		}
	})
}

// keepalive sends a tiny frame periodically so an idle daemon<->hub WebSocket
// is not closed by the edge (Cloudflare) as inactive. The peer ignores it.
func (c *Conn) keepalive() {
	t := time.NewTicker(25 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			if err := websocket.Message.Send(c.ws, []byte(`{"sys":"ka"}`)); err != nil {
				return
			}
			// A successful write proves nothing about the far end. Silence for
			// longer than the limit does: tear the socket down so the reconnect
			// path runs instead of waiting for a close that will never come.
			c.mu.Lock()
			silent := time.Since(c.lastRead)
			c.mu.Unlock()
			if silent > readSilenceLimit {
				_ = c.ws.Close() // unblocks readLoop, which fires OnClose
				return
			}
		}
	}
}

// Start begins the read loop and fires OnOpen. Call after registering handlers.
func (c *Conn) Start() {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return
	}
	c.started = true
	// Count the silence from the moment the socket starts, not from the zero
	// time, or the first keepalive tick would declare it dead immediately.
	c.lastRead = time.Now()
	onOpen := c.onOpen
	c.mu.Unlock()
	if onOpen != nil {
		onOpen()
	}
	go c.readLoop()
	go c.keepalive()
}

func (c *Conn) readLoop() {
	for {
		var data []byte
		if err := websocket.Message.Receive(c.ws, &data); err != nil {
			c.stop()
			c.mu.Lock()
			onClose := c.onClose
			c.mu.Unlock()
			if onClose != nil {
				onClose()
			}
			return
		}
		c.mu.Lock()
		c.lastRead = time.Now()
		onData := c.onData
		c.mu.Unlock()
		if onData != nil {
			onData(data)
		}
	}
}

// NewClaimSecret mints the credential that authorises claiming a session.
//
// It exists so the session id can go back to being what it looks like: a
// routing identifier, printed to a terminal and carried through logs without
// consequence. The secret goes only where a person carries it — inside the
// pairing QR, or inside a connection key — which is what lets a daemon treat
// "somebody scanned my screen" as evidence rather than a hope.
func NewClaimSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DialDaemon creates a new session on the hub and connects as the daemon role.
// daemonPubB64 (may be empty) is the X25519 public key published for E2EE.
// claimSecret (may be empty for legacy behaviour) gates who may claim it.
// It returns the connection (not yet started) and the session id.
func DialDaemon(hubURL, daemonPubB64, pubV2B64, claimSecret string) (*Conn, string, error) {
	if err := checkHubURL(hubURL); err != nil {
		return nil, "", err
	}
	var resp struct {
		SessionID   string `json:"session_id"`
		DaemonToken string `json:"daemon_token"`
	}
	body := map[string]any{"role": "daemon", "init": true, "versions": rpc.Supported}
	if daemonPubB64 != "" {
		body["pub"] = daemonPubB64
	}
	if pubV2B64 != "" {
		body["pub_v2"] = pubV2B64
	}
	if claimSecret != "" {
		body["claim_secret"] = claimSecret
	}
	if err := postJSON(hubURL+"/ws/sessions", body, &resp); err != nil {
		return nil, "", err
	}
	c, err := dialWS(hubURL, resp.SessionID, "daemon", resp.DaemonToken)
	if err != nil {
		return nil, "", err
	}
	c.sid, c.token = resp.SessionID, resp.DaemonToken
	return c, resp.SessionID, nil
}

// SessionID returns the daemon session id (set for DialDaemon connections).
func (c *Conn) SessionID() string { return c.sid }

// Token returns the daemon role token (set for DialDaemon connections).
func (c *Conn) Token() string { return c.token }

// ReconnectDaemon re-opens a daemon WebSocket to an EXISTING session without
// allocating a new one. It fails if the session no longer exists on the hub
// (e.g. the vault deleted it), which the caller uses to trigger a self-lock.
func ReconnectDaemon(hubURL, sessionID, token string) (*Conn, error) {
	if err := checkHubURL(hubURL); err != nil {
		return nil, err
	}
	c, err := dialWS(hubURL, sessionID, "daemon", token)
	if err != nil {
		return nil, err
	}
	c.sid, c.token = sessionID, token
	return c, nil
}

// JoinDaemon connects to an EXISTING, app-provisioned session as the daemon
// (reverse flow). Same wire path as ReconnectDaemon; named for clarity.
func JoinDaemon(hubURL, sessionID, token string) (*Conn, error) {
	return ReconnectDaemon(hubURL, sessionID, token)
}

// PublishPub uploads the daemon's public keys to an existing session. pubB64 is
// the v1 X25519 key; pubV2B64 is the v2 Noise static key. Both are published so
// a client can open either version without a second round trip.
func PublishPub(hubURL, sessionID, token, pubB64, pubV2B64 string) error {
	if err := checkHubURL(hubURL); err != nil {
		return err
	}
	// The version list travels with the pubkeys so a client learns what this
	// daemon speaks before it opens a socket. It is hub-supplied and therefore
	// not trusted; the daemon repeats it over the encrypted channel in STATUS
	// so a client can catch a hub that edited it.
	body, _ := json.Marshal(map[string]any{
		"pub": pubB64, "pub_v2": pubV2B64, "versions": rpc.Supported,
	})
	req, err := http.NewRequest(
		http.MethodPost,
		fmt.Sprintf("%s/ws/sessions/%s/pub", hubURL, sessionID),
		bytes.NewReader(body),
	)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Valet-Role-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("publish pub: %s", resp.Status)
	}
	return nil
}

// ControllerInfo is what the hub reports about the daemon when a vault claims
// the session. None of it is authenticated: the hub relays it and could have
// changed it, so a caller that needs the daemon's identity must check it
// against something that did not travel through the hub.
type ControllerInfo struct {
	DaemonPub   string // X25519 key of the retired v1 protocol; may be empty
	DaemonPubV2 string // Noise static key, base64; may be empty
	Versions    []int
}

// DialController claims an existing session and connects as the vault role. It
// also returns the daemon's published X25519 public key (base64; may be empty
// if the daemon did not enable E2EE) and the protocol versions the hub says the
// daemon supports. Both come from the hub and neither is trusted on its own.
func DialController(hubURL, sessionID, claimSecret string) (*Conn, string, []int, error) {
	c, info, err := DialControllerInfo(hubURL, sessionID, claimSecret)
	if err != nil {
		return nil, "", nil, err
	}
	return c, info.DaemonPub, info.Versions, nil
}

// DialControllerInfo is DialController with everything the hub said about the
// daemon, including its v2 key.
func DialControllerInfo(hubURL, sessionID, claimSecret string) (*Conn, ControllerInfo, error) {
	if err := checkHubURL(hubURL); err != nil {
		return nil, ControllerInfo{}, err
	}
	var resp struct {
		ControllerToken string `json:"controller_token"`
		DaemonPub       string `json:"daemon_pub"`
		DaemonPubV2     string `json:"daemon_pub_v2"`
		Versions        []int  `json:"versions"`
	}
	if err := postJSONWithHeader(
		fmt.Sprintf("%s/ws/sessions/%s/claim", hubURL, sessionID),
		"X-Valet-Claim-Secret", claimSecret, nil, &resp); err != nil {
		return nil, ControllerInfo{}, err
	}
	c, err := dialWS(hubURL, sessionID, "vault", resp.ControllerToken)
	if err != nil {
		return nil, ControllerInfo{}, err
	}
	return c, ControllerInfo{DaemonPub: resp.DaemonPub, DaemonPubV2: resp.DaemonPubV2, Versions: resp.Versions}, nil
}

func dialWS(hubURL, sid, role, token string) (*Conn, error) {
	wsURL := toWSScheme(hubURL) + "/ws/connect?sid=" + url.QueryEscape(sid) +
		"&role=" + url.QueryEscape(role) + "&token=" + url.QueryEscape(token)
	origin := strings.TrimSuffix(hubURL, "/")
	c, err := dialWebSocket(wsURL, origin)
	if err != nil {
		return nil, err
	}
	return &Conn{ws: c, done: make(chan struct{})}, nil
}

func toWSScheme(httpURL string) string {
	if strings.HasPrefix(httpURL, "https://") {
		return "wss://" + strings.TrimPrefix(httpURL, "https://")
	}
	return "ws://" + strings.TrimPrefix(httpURL, "http://")
}

func postJSON(endpoint string, body any, out any) error {
	return postJSONWithHeader(endpoint, "", "", body, out)
}

func postJSONWithHeader(endpoint, header, value string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if header != "" && value != "" {
		req.Header.Set(header, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("hub %s: %s: %s", endpoint, resp.Status, string(b))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// HubPublicOrigin asks the hub for the origin it wants people to see in links
// (GET /.well-known/valetfs-hub), so a session that joined through an older
// hostname still prints the canonical one. It falls back to the origin of
// hubURL itself on any failure: the answer only shapes a link that carries no
// secret, so a hub that does not know the endpoint must not stop a run.
func HubPublicOrigin(hubURL string) string {
	fallback := originOf(hubURL)
	if err := checkHubURL(hubURL); err != nil {
		return fallback
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(strings.TrimRight(httpBaseOf(hubURL), "/") + "/.well-known/valetfs-hub")
	if err != nil {
		return fallback
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fallback
	}
	var body struct {
		PublicOrigin string `json:"public_origin"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return fallback
	}
	if o := cleanOrigin(body.PublicOrigin, fallback); o != "" {
		return o
	}
	return fallback
}

// cleanOrigin accepts a bare http(s) origin — scheme and host, nothing else —
// and returns it without a trailing slash. Plain http is accepted only when the
// hub itself was reached over plain http (a loopback hub, or one the person
// opted into with --insecure-signaling); a hub served over https cannot
// downgrade the link.
func cleanOrigin(s, current string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	if u.Path != "" && u.Path != "/" {
		return ""
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !strings.HasPrefix(current, "http://") {
			return ""
		}
	default:
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// httpBaseOf maps a ws(s) hub URL to the http(s) one; http(s) passes through.
func httpBaseOf(hubURL string) string {
	switch {
	case strings.HasPrefix(hubURL, "wss://"):
		return "https://" + strings.TrimPrefix(hubURL, "wss://")
	case strings.HasPrefix(hubURL, "ws://"):
		return "http://" + strings.TrimPrefix(hubURL, "ws://")
	}
	return hubURL
}

// originOf is the scheme://host of a hub URL, in its http(s) form. Empty when
// the URL does not parse.
func originOf(hubURL string) string {
	u, err := url.Parse(httpBaseOf(strings.TrimSpace(hubURL)))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
