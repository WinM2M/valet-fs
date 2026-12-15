package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/flynn/noise"
	"github.com/mdp/qrterminal/v3"

	"github.com/anomalyco/valet-fs/internal/config"
	"github.com/anomalyco/valet-fs/internal/daemon"
	"github.com/anomalyco/valet-fs/internal/e2ee"
	"github.com/anomalyco/valet-fs/internal/node"
	"github.com/anomalyco/valet-fs/internal/session"
	"github.com/anomalyco/valet-fs/internal/transport/ws"
)

// wsLink is a daemon-side session on the signaling hub: created (QR flow) or
// joined (reverse flow), socket open, node not yet attached.
//
// Both `serve` and `run` need exactly this much before they differ — one waits
// for a signal, the other for a push — so it lives here rather than being
// copied into each and drifting.
type wsLink struct {
	Raw       *ws.Conn
	SID       string
	Token     string
	Signaling string

	static     noise.DHKey
	authorized *session.AuthorizedVaults
	joinAuth   [][]byte
	cfg        *config.Config
	d          *daemon.Daemon
}

// wsOptions tunes the parts of the setup that legitimately differ per caller.
type wsOptions struct {
	// ephemeralV1 skips loading or writing the retired v1 X25519 key pair, which
	// only exists to be published for clients that no longer ask for it. A
	// one-shot run leaves no private key on disk that nothing can use.
	ephemeralV1 bool
}

// openWSDaemon opens the control-plane session described by cfg and returns it
// ready to attach to a node.
// noiseKeyFile is where the v2 identity persists: beside the --resume-key-file,
// or nowhere (a fresh identity per process) when there is none.
func noiseKeyFile(cfg *config.Config) string {
	if cfg.ResumeKeyFile == "" {
		return ""
	}
	return cfg.ResumeKeyFile + ".noise"
}

func openWSDaemon(cfg *config.Config, d *daemon.Daemon, opt wsOptions) (*wsLink, error) {
	// Applies to the signaling URL from config and to the one carried inside a
	// --join key, which is supplied by whoever wrote that key.
	ws.SetAllowInsecure(cfg.InsecureSignaling)

	// The v1 key is published for clients that speak the protocol removed in
	// v0.4.0. A join flow that has been told to stay ephemeral does not create
	// it at all: publishing an empty string is honest about that, while writing
	// a private key into a file nothing reads is not.
	var v1Pub string
	if !(opt.ephemeralV1 && cfg.JoinKey != "") {
		var kp *e2ee.KeyPair
		var err error
		if cfg.ResumeKeyFile != "" {
			var reused bool
			kp, reused, err = e2ee.LoadOrGenerate(cfg.ResumeKeyFile)
			if err != nil {
				return nil, fmt.Errorf("e2ee key file: %w", err)
			}
			if reused {
				log.Println("valetd: reusing the persisted E2EE key (session identity preserved)")
			}
		} else if kp, err = e2ee.Generate(); err != nil {
			return nil, fmt.Errorf("e2ee keygen: %w", err)
		}
		v1Pub = kp.PubB64()
	}

	// The v2 identity is a separate key in a separate file. Same curve as the
	// v1 one, which is what makes sharing tempting; sharing would mean a flaw in
	// either protocol is not confined to that protocol.
	staticKey, reusedStatic, err := session.LoadOrGenerateStatic(noiseKeyFile(cfg))
	if err != nil {
		return nil, fmt.Errorf("noise key file: %w", err)
	}
	if reusedStatic {
		log.Println("valetd: reusing the persisted v2 identity")
	}
	// A public fingerprint, safe in scrollback. A CLI vault asks the person to
	// compare it, since the hub that relays the key is not trusted.
	fmt.Printf("Daemon identity fingerprint: %s\n", session.Fingerprint(staticKey.Public))

	authorized, err := session.OpenAuthorizedVaults(cfg.AuthorizedVaultsFile)
	if err != nil {
		return nil, fmt.Errorf("authorized vaults: %w", err)
	}

	link := &wsLink{
		static:     staticKey,
		authorized: authorized,
		cfg:        cfg,
		d:          d,
	}
	if cfg.JoinKey != "" {
		// Reverse flow: the app pre-created the session; join it as the daemon.
		key, err := decodeJoinKey(cfg.JoinKey)
		if err != nil {
			return nil, fmt.Errorf("invalid --join key: %w", err)
		}
		link.SID, link.Token = key.SID, key.Token
		signaling := key.Signaling
		if signaling == "" {
			signaling = cfg.SignalingURL
		}
		link.Signaling = signaling
		// A connection key that names its vault authorises exactly that one.
		// This is the reverse flow's advantage over the QR flow: the user
		// carried the key here, so nothing has to be taken on trust from the
		// hub, and there is no first-contact window to get wrong.
		if key.VaultPub != "" {
			pub, perr := session.ParsePub(key.VaultPub)
			if perr != nil {
				return nil, fmt.Errorf("invalid vault key in --join: %w", perr)
			}
			link.joinAuth = [][]byte{pub}
			log.Println("valetd: the connection key names its vault; only that identity is accepted")
		}
		if err := ws.PublishPub(signaling, link.SID, link.Token, v1Pub, session.PubB64(staticKey.Public)); err != nil {
			// The hub pins the daemon's key for the life of the session, so a
			// second identity for the same session is refused. That is the right
			// answer — it is also the one error here that has a single, ordinary
			// fix, so name it instead of leaving a bare 409.
			if strings.Contains(err.Error(), "409") {
				return nil, fmt.Errorf("publish pubkey: %w (this session already has a different daemon "+
					"identity; pass --resume-key-file <path> so a re-run uses the same key)", err)
			}
			return nil, fmt.Errorf("publish pubkey: %w", err)
		}
		raw, err := ws.JoinDaemon(signaling, link.SID, link.Token)
		if err != nil {
			return nil, fmt.Errorf("join session: %w", err)
		}
		link.Raw = raw
		link.printJoined()
		return link, nil
	}

	link.Signaling = cfg.SignalingURL
	claimSecret, err := ws.NewClaimSecret()
	if err != nil {
		return nil, fmt.Errorf("claim secret: %w", err)
	}
	raw, sid, err := ws.DialDaemon(link.Signaling, v1Pub, session.PubB64(staticKey.Public), claimSecret)
	if err != nil {
		return nil, fmt.Errorf("ws dial: %w", err)
	}
	link.Raw, link.SID, link.Token = raw, sid, raw.Token()
	// The QR carries the E2EE public key (authenticated out of band by the
	// scan), the session id, the signaling URL — and the claim secret.
	//
	// The secret is in the QR and NOWHERE ELSE. Printing it as text, the way the
	// session id is printed below, would put it in scrollback, log files, CI
	// output and an agent's transcript, and the point of it is that the only
	// practical way to obtain it is to look at this screen. That is what turns
	// "I am standing in front of this machine" into something the daemon can act
	// on rather than something only the person holding the phone knows.
	qrPayload, _ := json.Marshal(map[string]any{
		"v": 1, "sid": sid, "signaling": link.Signaling, "pub": v1Pub,
		"pub2": session.PubB64(staticKey.Public), "claim": claimSecret,
	})
	qrterminal.GenerateHalfBlock(string(qrPayload), qrterminal.L, os.Stdout)
	fmt.Printf("Session ID: %s\n", sid)
	fmt.Println("Scan with the ValetFS mobile app to pair (E2EE).")
	fmt.Println("The QR carries a one-time claim secret; typing the session ID alone will not pair.")
	return link, nil
}

// printJoined announces a joined session. It is printed to stdout and written
// straight through (os.Stdout is unbuffered), because the caller's next move
// depends on it: an agent or a script that has been handed a connection key
// needs to know the wait has started, not discover later that it was silent.
func (l *wsLink) printJoined() {
	fmt.Printf("Joined session: %s\n", l.SID)
	fmt.Println("Your vault can now push secrets and control this daemon (E2EE).")
}

// Close tears down the hub socket. `run` deliberately does not call it (the
// reconnect handler would chase a session it is leaving); tests use it to end a
// harness cleanly.
func (l *wsLink) Close() {
	if l.Raw != nil {
		_ = l.Raw.Close()
	}
}

// Attach wires the session into the logical node, with the reconnect-or-self-lock
// policy: losing the control plane must not leave secrets mounted
// (deny-by-default).
func (l *wsLink) Attach(n *node.MemoryNode) {
	var attach func(raw *ws.Conn)
	reconnect := func() {
		// Try to re-join the SAME session. If the session is gone (e.g. the
		// vault "forgot" it -> DO deleted), every attempt fails; after the
		// window we self-lock.
		deadline := time.Now().Add(30 * time.Second)
		backoff := time.Second
		for time.Now().Before(deadline) {
			time.Sleep(backoff)
			raw, err := ws.ReconnectDaemon(l.Signaling, l.SID, l.Token)
			if err == nil {
				log.Println("valetd: reconnected to control plane")
				attach(raw)
				return
			}
			if backoff < 8*time.Second {
				backoff *= 2
			}
		}
		log.Println("valetd: control plane lost (session gone); self-locking (unmount + wipe)")
		_ = l.d.Unmount()
		l.d.MemFS().Wipe()
		_ = l.d.WipeHistory()
	}
	attach = func(raw *ws.Conn) {
		auth := l.joinAuth
		if auth == nil {
			auth = l.authorized.Keys()
		}
		dc, err := session.NewDaemon(session.Config{
			Inner:      raw,
			SessionID:  l.SID,
			Static:     l.static,
			Authorised: auth,
			OnPin: func(pub []byte) error {
				// Trust on first use, and only when nothing was authorised:
				// record it so a restart is not another first contact.
				if err := l.authorized.Add(pub, session.DefaultLabel(time.Now())); err != nil {
					log.Printf("valetd: could not record the vault identity: %v", err)
					return err
				}
				log.Printf("valetd: pinned vault identity %s (edit %s to change)",
					session.PubB64(pub), l.cfg.AuthorizedVaultsFile)
				return nil
			},
			OnLegacyPeer: func() {
				log.Println("valetd: a peer opened a v1 session and was ignored: v1 is no longer served " +
					"(update the app or CLI)")
			},
		})
		if err != nil {
			log.Fatalf("valetd: session: %v", err)
		}
		n.Attach(dc)
		dc.OnClose(func() {
			log.Println("valetd: ws connection closed; attempting reconnect")
			go reconnect()
		})
		if err := dc.Start(context.Background()); err != nil {
			log.Printf("valetd: session start: %v", err)
		}
	}
	attach(l.Raw)
}
