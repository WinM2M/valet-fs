// Package hub implements a minimal WebSocket session hub that mirrors the
// Cloudflare Durable Object contract used by ValetFS' control plane:
//
//   - one logical session per id, addressable by both peers
//   - each peer connects OUTBOUND (NAT-friendly; no inbound ports)
//   - the hub relays opaque app frames between the daemon and vault roles
//   - the hub emits presence frames ({"sys":"peer_online"|"peer_offline"})
//     so the daemon can drive its grace timer
//
// It is used as the in-process reference hub for automated local tests, and is
// also runnable as a self-hosted Go alternative to the Durable Object.
package hub

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/net/websocket"
)

const (
	roleDaemon = "daemon"
	roleVault  = "vault"
)

// presence is the system frame the hub pushes to a peer about the other peer.
type presence struct {
	Sys  string `json:"sys"`
	Role string `json:"role"`
}

type session struct {
	mu          sync.Mutex
	id          string
	daemonTok   string
	vaultTok    string
	daemonPub   string                     // X25519 public key (base64) for E2EE
	conns       map[string]*websocket.Conn // role -> conn
	versions    []int
	claimHash   string
	daemonPubV2 string
}

func (s *session) other(role string) string {
	if role == roleDaemon {
		return roleVault
	}
	return roleDaemon
}

// Server is an http.Handler exposing the hub endpoints.
type Server struct {
	mu       sync.Mutex
	sessions map[string]*session
	idgen    func() string
}

// New returns an empty hub.
func New() *Server {
	return &Server{sessions: map[string]*session{}, idgen: randomHex}
}

func randomHex() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ServeHTTP routes:
//
//	POST /sessions            {role:"daemon",init:true} -> {session_id,daemon_token}
//	POST /sessions/<id>/claim                            -> {controller_token}
//	POST /sessions/<id>/pub   daemon publishes its public keys (setpub)
//	GET  /ws?sid=&role=&token=                           -> websocket upgrade
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/ws/sessions" && r.Method == http.MethodPost:
		s.handleCreate(w, r)
	case strings.HasPrefix(r.URL.Path, "/ws/sessions/") && strings.HasSuffix(r.URL.Path, "/claim") && r.Method == http.MethodPost:
		s.handleClaim(w, r)
	case strings.HasPrefix(r.URL.Path, "/ws/sessions/") && strings.HasSuffix(r.URL.Path, "/pub") && r.Method == http.MethodPost:
		s.handleSetPub(w, r)
	case r.URL.Path == "/ws/connect":
		websocket.Handler(s.handleWS).ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role        string `json:"role"`
		Init        bool   `json:"init"`
		Pub         string `json:"pub"`
		PubV2       string `json:"pub_v2"`
		Versions    []int  `json:"versions"`
		ClaimSecret string `json:"claim_secret"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Role != roleDaemon {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be daemon"})
		return
	}
	sess := &session{
		id: s.idgen(), daemonTok: randomHex(), daemonPub: body.Pub, daemonPubV2: body.PubV2,
		versions: body.Versions, conns: map[string]*websocket.Conn{},
	}
	// Only the hash, as the Cloudflare hub does. A self-hosted hub is not a more
	// trusted place to keep the credential that opens a vault.
	if body.ClaimSecret != "" {
		sum := sha256.Sum256([]byte(body.ClaimSecret))
		sess.claimHash = hex.EncodeToString(sum[:])
	}
	s.mu.Lock()
	s.sessions[sess.id] = sess
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"session_id": sess.id, "daemon_token": sess.daemonTok})
}

func (s *Server) handleClaim(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/ws/sessions/"), "/claim")
	s.mu.Lock()
	sess := s.sessions[id]
	s.mu.Unlock()
	if sess == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such session"})
		return
	}
	sess.mu.Lock()
	// The session id is an identifier, not a credential: it is printed to a
	// terminal and travels through logs. Where a claim secret was set, it is
	// what authorises claiming — and both hubs have to agree on that, or the
	// weaker one becomes the way in.
	if sess.claimHash != "" {
		sum := sha256.Sum256([]byte(r.Header.Get("X-Valet-Claim-Secret")))
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(sess.claimHash)) != 1 {
			sess.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
	}
	first := sess.vaultTok == ""
	if first {
		sess.vaultTok = randomHex()
	}
	tok := sess.vaultTok
	pub := sess.daemonPub
	pubV2 := sess.daemonPubV2
	versions := sess.versions
	sess.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"controller_token": tok, "daemon_pub": pub, "daemon_pub_v2": pubV2,
		"versions": versions, "first_claim": first,
	})
}

// handleSetPub is the reverse flow's publish step: a daemon that joined a
// session the app created announces its public keys there. The Cloudflare hub
// calls this "setpub" and applies first-writer-wins to both keys, so a party who
// later obtains the daemon token cannot swap the identity a client is about to
// authenticate against. This implementation has to agree, or the weaker hub
// becomes the way to mount that substitution.
func (s *Server) handleSetPub(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/ws/sessions/"), "/pub")
	var body struct {
		Pub      string `json:"pub"`
		PubV2    string `json:"pub_v2"`
		Versions []int  `json:"versions"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	s.mu.Lock()
	sess := s.sessions[id]
	s.mu.Unlock()
	if sess == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such session"})
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.daemonTok == "" || r.Header.Get("X-Valet-Role-Token") != sess.daemonTok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if body.PubV2 != "" {
		if sess.daemonPubV2 != "" && sess.daemonPubV2 != body.PubV2 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "daemon_pub_v2 already set"})
			return
		}
		sess.daemonPubV2 = body.PubV2
	}
	if body.Pub != "" {
		if sess.daemonPub != "" && sess.daemonPub != body.Pub {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "daemon_pub already set"})
			return
		}
		sess.daemonPub = body.Pub
	}
	if len(body.Versions) > 0 {
		sess.versions = body.Versions
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleWS(ws *websocket.Conn) {
	q := ws.Request().URL.Query()
	id, role, tok := q.Get("sid"), q.Get("role"), q.Get("token")
	s.mu.Lock()
	sess := s.sessions[id]
	s.mu.Unlock()
	if sess == nil || (role != roleDaemon && role != roleVault) {
		return
	}

	// Authenticate by role token.
	sess.mu.Lock()
	want := sess.daemonTok
	if role == roleVault {
		want = sess.vaultTok
	}
	if want == "" || tok != want {
		sess.mu.Unlock()
		return
	}
	sess.conns[role] = ws
	otherConn := sess.conns[sess.other(role)]
	sess.mu.Unlock()

	// Presence: tell the existing peer we're online, and tell us about it.
	if otherConn != nil {
		sendPresence(otherConn, "peer_online", role)
		sendPresence(ws, "peer_online", sess.other(role))
	}

	defer func() {
		sess.mu.Lock()
		if sess.conns[role] == ws {
			delete(sess.conns, role)
		}
		peer := sess.conns[sess.other(role)]
		sess.mu.Unlock()
		if peer != nil {
			sendPresence(peer, "peer_offline", role)
		}
	}()

	// Relay loop: forward frames to the other role, minus the ones only the hub
	// may send. See isSystemFrame.
	for {
		var data []byte
		if err := websocket.Message.Receive(ws, &data); err != nil {
			return
		}
		if isSystemFrame(data) {
			// Answer a keepalive so the sender can tell a live socket from a
			// half-open one; a write alone proves nothing. The reply goes back
			// to the sender, never onward to the peer.
			if isKeepalive(data) {
				_ = websocket.Message.Send(ws, []byte(`{"sys":"ka_ack"}`))
			}
			continue
		}
		sess.mu.Lock()
		peer := sess.conns[sess.other(role)]
		sess.mu.Unlock()
		if peer != nil {
			_ = websocket.Message.Send(peer, data)
		}
	}
}

// isSystemFrame reports whether a frame a peer sent claims to be a presence or
// system frame. Presence drives the daemon's grace timer — peer_offline starts
// the countdown that unmounts and wipes, peer_online cancels it — so relaying a
// peer's own presence frames would let either side destroy the other's secrets
// or keep a daemon unlocked forever. Only the hub speaks presence.
// The rule is "carries a sys key at all", not "carries a sys string". Anything
// looser invites a bypass hunt, and the Cloudflare hub applies the same rule, so
// the two implementations cannot drift into disagreeing about a frame.
// isKeepalive reports the frame a daemon sends to keep the socket warm.
func isKeepalive(data []byte) bool {
	var probe struct {
		Sys string `json:"sys"`
	}
	return json.Unmarshal(data, &probe) == nil && probe.Sys == "ka"
}

func isSystemFrame(data []byte) bool {
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil {
		return false // not JSON, or not an object: opaque app payload, relay it
	}
	// encoding/json, which decodes these frames on the receiving side, matches
	// keys case-insensitively with Unicode folding, so "SYS" and "ſys" reach the
	// same field as "sys". Test the same way or those pass as app payload.
	for k := range probe {
		if strings.EqualFold(k, "sys") {
			return true
		}
	}
	return false
}

func sendPresence(ws *websocket.Conn, sys, role string) {
	b, _ := json.Marshal(presence{Sys: sys, Role: role})
	_ = websocket.Message.Send(ws, b)
}
