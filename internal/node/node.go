// Package node implements the daemon-side logical control node that sits on top
// of a transport.Conn. It owns:
//
//   - the RPC dispatcher (WRITE/DELETE/STATUS/MANIFEST/PULL/UNMOUNT/LOCK/SET_CONFIG)
//     against the in-memory file system, and
//   - the AUTHORITATIVE grace timer: when the hub reports the vault peer went
//     offline, it starts a countdown and auto-locks (unmount + wipe) on expiry,
//     cancelling if the vault returns in time. This is policy B ("screensaver"
//     style) from the control-plane design.
//
// The grace timer lives here (not in the hub/DO) because the daemon is what
// physically enforces unmount; the DO Alarm is only a backup.
package node

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path"
	"sync"
	"time"

	"github.com/anomalyco/valet-fs/internal/rpc"
	"github.com/anomalyco/valet-fs/internal/transport"
	"github.com/anomalyco/valet-fs/internal/vfs"
)

// Config wires the node to its file system and lock policy.
type Config struct {
	FS *vfs.MemFS
	// Grace is how long the VFS stays mounted after the vault goes offline.
	// Zero means lock immediately on disconnect.
	Grace time.Duration
	// Lock performs the actual unmount + heap wipe. Called on grace expiry and
	// on an explicit LOCK request.
	Lock func()
	// Unmount stops serving the VFS WITHOUT wiping the heap (the UNMOUNT RPC).
	// Distinct from Lock, which unmounts AND wipes. Optional; if nil, UNMOUNT
	// falls back to Lock for backward compatibility.
	Unmount func()
	// Remount re-establishes the VFS mount if it was torn down (after a
	// LOCK/UNMOUNT or grace auto-lock). Called when a WRITE arrives so a
	// re-push re-serves the data instead of orphaning it in an unmounted heap.
	Remount func()
	// Mounted reports the current mount state for STATUS.
	Mounted func() bool
	// Serving, when set, augments STATUS with transport-backend detail so a
	// client (the app) can distinguish "unmounted + wiped" (mounted=false)
	// from "serving over WebDAV because the host has no FUSE" (mounted=true,
	// backend=webdav). Optional for backward compatibility.
	Serving func() ServeInfo
	// Mode is how this daemon was started: ModeServe (the long-lived daemon) or
	// ModeRun (`valetfs run`, which waits for one push, runs one command and
	// exits). Empty means ModeServe, so existing callers need not change.
	//
	// It is reported in STATUS because the app cannot otherwise tell the two
	// apart: a run daemon has no frontend, so it looks like a serve daemon on a
	// host with neither FUSE nor WebDAV (mounted=true, backend=none), and the app
	// would show "unsupported host" for a process that is working as intended.
	Mode string
	// RunInfo, in ModeRun, reports where the one-shot run is (waiting for the
	// push or running its command), when the wait gives up, and what it is
	// waiting for, so the app can show a countdown instead of a grace card. It is
	// a callback rather than a value because the phase changes after the node is
	// built. Ignored in ModeServe.
	RunInfo func() *RunInfo
	// PushedBy, when set, is told how the data in each WRITE or BUNDLE frame
	// came to be sent, as the vault reports it in the optional "pushed_by"
	// param: PushedManual, PushedAuto, or PushedUnknown when the param is absent
	// or not one of those (an older app). It is called before the files land, so
	// a waiter that sees the data can already read how it arrived.
	PushedBy func(by string)
}

// Daemon modes reported in STATUS "mode".
const (
	ModeServe = "serve"
	ModeRun   = "run"
)

// One-shot run phases reported in STATUS "run.phase".
const (
	// RunPhaseWaiting: blocked until the push the run is waiting for arrives.
	RunPhaseWaiting = "waiting"
	// RunPhaseRunning: the wait is over and the command has been started. There
	// is no "done": the process exits when the command does, and the app learns
	// that from the daemon going offline.
	RunPhaseRunning = "running"
)

// How a push came to be sent, as the vault reports it in the "pushed_by" param
// of WRITE and BUNDLE. See docs/approve-link.md.
const (
	PushedManual  = "manual"  // the person approved this push
	PushedAuto    = "auto"    // the vault pushed without asking (auto-approve)
	PushedUnknown = "unknown" // absent or unrecognised: an older vault
)

// PushedByParam reads the optional "pushed_by" param. Anything other than the
// two known values is PushedUnknown, so a vault cannot put free text into the
// daemon's log through it.
func PushedByParam(params map[string]any) string {
	switch v, _ := params["pushed_by"].(string); v {
	case PushedManual, PushedAuto:
		return v
	}
	return PushedUnknown
}

// RunInfo is the one-shot run state STATUS reports under "run".
type RunInfo struct {
	Phase string // RunPhaseWaiting | RunPhaseRunning
	// Deadline is when the wait gives up and the process wipes and exits.
	// It stays meaningful only while Phase is waiting; once the command runs,
	// the command's own lifetime takes over.
	Deadline time.Time
	// WaitingFor are vault paths in manifest form ("/keys/aws.env", no "fs:"
	// prefix), so the app can match them against its own list without parsing
	// CLI syntax. Empty means "the first push of anything".
	WaitingFor []string
	// WaitAny is true when any one of WaitingFor ends the wait, rather than all.
	WaitAny bool
	// ApproveURL is the link the run printed for the person to approve the push
	// on their vault (docs/approve-link.md). Empty when none was built.
	ApproveURL string
	// PushedBy is how the last push arrived: PushedManual, PushedAuto, or
	// PushedUnknown (also before any push).
	PushedBy string
}

// ServeInfo describes which frontend is actually serving the VFS, for STATUS.
type ServeInfo struct {
	Backend       string // "fuse" | "webdav" | "none"
	FuseActive    bool   // a real kernel FUSE mount is serving
	FuseError     string // last FUSE mount error (empty when on WebDAV fallback)
	WebdavServing bool   // loopback WebDAV server is up
	WebdavAddr    string // bound WebDAV loopback address (informational)
}

// MemoryNode is the daemon-side control endpoint.
type MemoryNode struct {
	cfg  Config
	disp *rpc.Dispatcher
	xf   *transfers

	mu    sync.Mutex
	conn  transport.Conn
	grace *time.Timer
	// When a countdown is running, the instant it fires. Zero otherwise. Kept
	// alongside the timer because time.Timer cannot be asked how much is left,
	// and callers need to see the deadline, not just that one exists.
	graceEnd time.Time
}

// New builds a node and registers its handlers.
func New(cfg Config) *MemoryNode {
	n := &MemoryNode{cfg: cfg, disp: rpc.NewDispatcher(), xf: newTransfers()}
	n.register()
	return n
}

// Attach binds the node to a connection, routing inbound frames.
func (n *MemoryNode) Attach(c transport.Conn) {
	n.mu.Lock()
	n.conn = c
	n.mu.Unlock()
	c.OnData(n.onData)
}

type sysFrame struct {
	Sys  string `json:"sys"`
	Role string `json:"role"`
}

func (n *MemoryNode) onData(b []byte) {
	// Presence frames are plaintext and come from the hub, so they may only ever
	// make this daemon MORE locked, never less.
	//
	// peer_offline arms the countdown. If that were ever forged the worst case
	// is an unnecessary lock, which is an inconvenience, not a breach.
	//
	// peer_online used to cancel it, and that is the dangerous direction: a
	// hostile hub could hold a daemon unlocked indefinitely by repeating it, so
	// the guarantee that secrets go when the phone goes away would rest on an
	// unauthenticated channel. Cancelling is now driven only by real traffic
	// from the peer, below.
	var sys sysFrame
	if json.Unmarshal(b, &sys) == nil && sys.Sys != "" {
		// Not in run mode: a one-shot run's lifetime is its own timeout, and the
		// command it starts must not have its secrets wiped out from under it by
		// a second clock. Arming here would also make STATUS report a grace
		// countdown (days, by default) for a process that ends in minutes.
		if sys.Role == "vault" && sys.Sys == "peer_offline" && !n.isRun() {
			n.startGrace()
		}
		return
	}
	// A non-sys frame is a real request from the peer, which proves it is
	// connected right now — and under E2EE it also proves the sender holds the
	// session key, because anything else fails to decrypt before reaching here.
	// That is the only evidence allowed to cancel the countdown.
	//
	// (Without E2EE the frame is merely plaintext from whoever is in the
	// session. v2 makes the authenticated channel mandatory and closes that.)
	n.cancelGrace()
	reply, isReq := n.disp.Dispatch(b)
	if isReq && reply != nil {
		n.mu.Lock()
		conn := n.conn
		n.mu.Unlock()
		if conn != nil {
			_ = conn.Send(reply)
		}
	}
}

// isRun reports whether this node belongs to a one-shot `valetfs run`.
func (n *MemoryNode) isRun() bool { return n.cfg.Mode == ModeRun }

// --- grace timer (authoritative) ---

// startGrace arms the countdown if none is running. It never moves a deadline
// that is already ticking: the frames that call it are unauthenticated presence
// from the hub, and a sender who could push the deadline back by repeating them
// could keep secrets mounted long after the phone went away.
func (n *MemoryNode) startGrace() { n.armGrace(false) }

// restartGrace re-arms the countdown from now, for a change the operator made.
func (n *MemoryNode) restartGrace() { n.armGrace(true) }

func (n *MemoryNode) armGrace(restart bool) {
	n.mu.Lock()
	if n.grace != nil {
		if !restart {
			n.mu.Unlock()
			return
		}
		n.grace.Stop()
		n.grace = nil
	}
	d := n.cfg.Grace
	lock := n.cfg.Lock
	if d <= 0 {
		n.mu.Unlock()
		if lock != nil {
			lock()
		}
		return
	}
	var t *time.Timer
	t = time.AfterFunc(d, func() {
		// The countdown is over: it is no longer running, so a later offline
		// notice must be able to arm a new one.
		n.mu.Lock()
		if n.grace == t {
			n.grace = nil
			n.graceEnd = time.Time{}
		}
		n.mu.Unlock()
		if lock != nil {
			lock()
		}
	})
	n.grace = t
	n.graceEnd = time.Now().Add(d)
	n.mu.Unlock()
}

func (n *MemoryNode) cancelGrace() {
	n.mu.Lock()
	if n.grace != nil {
		n.grace.Stop()
		n.grace = nil
	}
	n.graceEnd = time.Time{}
	n.mu.Unlock()
}

// GraceState reports the configured window, whether a countdown is currently
// running, and how much of it is left. Without this a client can neither show
// which grace is in effect nor tell that secrets are already on a deadline.
func (n *MemoryNode) GraceState() (configured time.Duration, armed bool, remaining time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	configured = n.cfg.Grace
	if n.grace == nil || n.graceEnd.IsZero() {
		return configured, false, 0
	}
	remaining = time.Until(n.graceEnd)
	if remaining < 0 {
		remaining = 0
	}
	return configured, true, remaining
}

// ArmGrace starts the grace countdown as if the vault were offline. The reverse
// (join) flow uses this so a daemon that is never claimed does not stay mounted
// forever; a vault coming online cancels it.
func (n *MemoryNode) ArmGrace() { n.startGrace() }

// SetGrace updates the grace window at runtime. A countdown already in flight
// is restarted against the new window: otherwise raising the grace after the
// vault went offline would silently leave the old, shorter deadline armed, and
// the caller has no way to observe or undo that.
func (n *MemoryNode) SetGrace(d time.Duration) {
	n.mu.Lock()
	n.cfg.Grace = d
	rearm := n.grace != nil
	n.mu.Unlock()
	if rearm {
		// restartGrace takes the same lock, so it must be called unlocked.
		n.restartGrace()
	}
}

// --- handlers ---

func (n *MemoryNode) register() {
	fs := n.cfg.FS

	n.disp.Handle(rpc.MethodWrite, func(req rpc.Message) (map[string]any, error) {
		p, _ := req.Params["path"].(string)
		if p == "" {
			return nil, fmt.Errorf("missing path")
		}
		data, err := decodeContent(req.Params)
		if err != nil {
			return nil, err
		}
		// A write means the vault wants data served again. If a prior LOCK/UNMOUNT
		// or grace auto-lock tore the mount down, re-establish it so the re-pushed
		// secret is actually served instead of orphaned in an unmounted heap.
		if n.cfg.Remount != nil {
			n.cfg.Remount()
		}
		if dir := path.Dir(p); dir != "" && dir != "/" {
			_ = fs.MkdirAll(dir, 0o755)
		}
		n.notePushedBy(req.Params)
		if err := fs.Write(p, data, 0o600); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	})

	n.disp.Handle(rpc.MethodDelete, func(req rpc.Message) (map[string]any, error) {
		p, _ := req.Params["path"].(string)
		if p == "" {
			return nil, fmt.Errorf("missing path")
		}
		if err := fs.Remove(p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	})

	// LOCK: unmount AND wipe the heap (deny-by-default panic / screensaver).
	n.disp.Handle(rpc.MethodLock, func(req rpc.Message) (map[string]any, error) {
		n.cancelGrace()
		if n.cfg.Lock != nil {
			n.cfg.Lock()
		}
		return map[string]any{"locked": true}, nil
	})

	// UNMOUNT: stop serving but PRESERVE the heap (distinct from LOCK). Falls back
	// to Lock if no unmount-only hook was wired, for backward compatibility.
	n.disp.Handle(rpc.MethodUnmount, func(req rpc.Message) (map[string]any, error) {
		n.cancelGrace()
		if n.cfg.Unmount != nil {
			n.cfg.Unmount()
		} else if n.cfg.Lock != nil {
			n.cfg.Lock()
		}
		return map[string]any{"unmounted": true}, nil
	})

	n.disp.Handle(rpc.MethodStatus, func(req rpc.Message) (map[string]any, error) {
		mounted := false
		if n.cfg.Mounted != nil {
			mounted = n.cfg.Mounted()
		}
		graceCfg, graceArmed, graceLeft := n.GraceState()
		res := map[string]any{
			"mounted":       mounted,
			"used":          fs.Used(),
			"version":       fs.Version(),
			"grace_seconds": int64(graceCfg / time.Second),
			"grace_armed":   graceArmed,
			// Repeated here on purpose. The client also learns this list from
			// the hub's claim response, which the hub could have edited to push
			// the session onto an older protocol. This copy arrives over the
			// encrypted channel, so the two disagreeing means the hub lied.
			"protocol_versions": rpc.Supported,
			// Bulk transfer encodings this daemon accepts in BUNDLE and offers
			// on PULL. Absent on older daemons, which is how the app knows to
			// stay on per-file WRITE and plain PULL.
			"encodings": Encodings,
		}
		if graceArmed {
			res["grace_remaining_seconds"] = int64(graceLeft / time.Second)
		}
		// Always present on daemons that know about modes, so the app can treat
		// its absence as "older daemon" rather than guess from backend.
		res["mode"] = ModeServe
		if n.isRun() {
			res["mode"] = ModeRun
			if run := n.runStatus(); run != nil {
				res["run"] = run
			}
		}
		if n.cfg.Serving != nil {
			s := n.cfg.Serving()
			res["backend"] = s.Backend
			res["serving"] = s.FuseActive || s.WebdavServing
			res["fuse"] = map[string]any{"active": s.FuseActive, "error": s.FuseError}
			res["webdav"] = map[string]any{"serving": s.WebdavServing, "addr": s.WebdavAddr}
		}
		return res, nil
	})

	n.disp.Handle(rpc.MethodManifest, func(req rpc.Message) (map[string]any, error) {
		entries := fs.Manifest()
		out := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			out = append(out, map[string]any{
				"path": e.Path, "sha": e.SHA, "size": e.Size,
				"mod_time": e.ModTime.UTC().Format(time.RFC3339Nano),
			})
		}
		return map[string]any{"version": fs.Version(), "entries": out}, nil
	})

	n.disp.Handle(rpc.MethodPull, func(req rpc.Message) (map[string]any, error) {
		paths, _ := req.Params["paths"].([]any)
		if acceptsGzip(req.Params) {
			var files []bundleFile
			for _, pv := range paths {
				p, _ := pv.(string)
				if p == "" {
					continue
				}
				if data, err := fs.Read(p); err == nil {
					files = append(files, bundleFile{Path: p, Data: data})
				}
			}
			wire, raw, err := EncodeBundle(files)
			if err != nil {
				return nil, err
			}
			id, chunks := n.xf.offer(wire)
			// No blobs here: the app fetches the chunks with PULL_CHUNK.
			return map[string]any{
				"enc": EncGzip, "xfer": id, "chunks": chunks,
				"total": len(wire), "raw": raw, "files": len(files),
			}, nil
		}
		blobs := map[string]any{}
		for _, pv := range paths {
			p, _ := pv.(string)
			if p == "" {
				continue
			}
			data, err := fs.Read(p)
			if err != nil {
				continue
			}
			blobs[p] = base64.StdEncoding.EncodeToString(data)
		}
		return map[string]any{"blobs": blobs}, nil
	})

	n.disp.Handle(rpc.MethodPullChunk, func(req rpc.Message) (map[string]any, error) {
		id, _ := req.Params["xfer"].(string)
		seq, ok := intParam(req.Params, "seq")
		if id == "" || !ok {
			return nil, fmt.Errorf("missing xfer or seq")
		}
		data, last, err := n.xf.chunk(id, seq)
		if err != nil {
			return nil, err
		}
		return map[string]any{"seq": seq, "last": last, "data_b64": base64.StdEncoding.EncodeToString(data)}, nil
	})

	// BUNDLE: one chunk of a compressed push. Nothing touches the file system
	// until the last chunk arrives and the whole bundle decodes, so a push cut
	// off half way leaves the VFS exactly as it was.
	n.disp.Handle(rpc.MethodBundle, func(req rpc.Message) (map[string]any, error) {
		if enc, _ := req.Params["enc"].(string); enc != EncGzip {
			return nil, fmt.Errorf("bundle: unsupported encoding %q", enc)
		}
		id, _ := req.Params["xfer"].(string)
		seq, ok := intParam(req.Params, "seq")
		if id == "" || len(id) > 64 || !ok {
			return nil, fmt.Errorf("missing xfer or seq")
		}
		last, _ := req.Params["last"].(bool)
		data, err := decodeB64Param(req.Params, "data_b64")
		if err != nil {
			return nil, fmt.Errorf("bundle: %w", err)
		}
		wire, err := n.xf.appendChunk(id, seq, last, data)
		if err != nil {
			return nil, err
		}
		if wire == nil {
			return map[string]any{"received": seq}, nil
		}
		files, err := DecodeBundle(wire)
		if err != nil {
			return nil, err
		}
		if n.cfg.Remount != nil {
			n.cfg.Remount()
		}
		n.notePushedBy(req.Params)
		// All at once: a one-shot run waiting on the vault must not see the
		// first file of a bundle and start its command before the rest land.
		batch := make([]vfs.File, 0, len(files))
		for _, f := range files {
			batch = append(batch, vfs.File{Path: f.Path, Data: f.Data})
		}
		if err := fs.WriteAll(batch, 0o600); err != nil {
			return nil, fmt.Errorf("bundle: %w", err)
		}
		return map[string]any{"received": seq, "written": len(files)}, nil
	})

	n.disp.Handle(rpc.MethodSetConfig, func(req rpc.Message) (map[string]any, error) {
		if v, ok := req.Params["grace_seconds"]; ok {
			if secs, ok := toFloat(v); ok {
				n.SetGrace(time.Duration(secs) * time.Second)
			}
		}
		return map[string]any{"ok": true}, nil
	})
}

// decodeContent accepts either a base64 "content_b64" field or a plain
// "content" string, returning the raw bytes.
func decodeContent(params map[string]any) ([]byte, error) {
	if b64, ok := params["content_b64"].(string); ok {
		return base64.StdEncoding.DecodeString(b64)
	}
	if s, ok := params["content"].(string); ok {
		return []byte(s), nil
	}
	return nil, nil
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	}
	return 0, false
}

// notePushedBy forwards a push frame's "pushed_by" to the PushedBy hook.
func (n *MemoryNode) notePushedBy(params map[string]any) {
	if n.cfg.PushedBy != nil {
		n.cfg.PushedBy(PushedByParam(params))
	}
}

// runStatus renders RunInfo for STATUS. A run node without a RunInfo callback
// (or one that returns nil) still reports mode "run", just without the detail.
func (n *MemoryNode) runStatus() map[string]any {
	if n.cfg.RunInfo == nil {
		return nil
	}
	ri := n.cfg.RunInfo()
	if ri == nil {
		return nil
	}
	// Never null: the app reads an empty list as "first push of anything".
	waiting := append([]string{}, ri.WaitingFor...)
	pushedBy := ri.PushedBy
	if pushedBy == "" {
		pushedBy = PushedUnknown
	}
	var deadline int64
	if !ri.Deadline.IsZero() {
		deadline = ri.Deadline.UnixMilli()
	}
	return map[string]any{
		"phase":       ri.Phase,
		"deadline_ms": deadline,
		"waiting_for": waiting,
		"wait_any":    ri.WaitAny,
		"approve_url": ri.ApproveURL,
		"pushed_by":   pushedBy,
	}
}
