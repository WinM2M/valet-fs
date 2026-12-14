package node

import (
	"testing"
	"time"

	"github.com/anomalyco/valet-fs/internal/rpc"
	"github.com/anomalyco/valet-fs/internal/vfs"
)

// A serve daemon (including one built without setting Mode, as every caller did
// before modes existed) says "serve" and carries no run block, so the app never
// mistakes it for a one-shot run.
func TestStatusServeModeHasNoRunBlock(t *testing.T) {
	for _, mode := range []string{"", ModeServe} {
		n := New(Config{FS: vfs.New(0), Mode: mode, Mounted: func() bool { return true },
			RunInfo: func() *RunInfo { return &RunInfo{Phase: RunPhaseWaiting} }})
		m := call(t, n, rpc.MethodStatus, nil)
		if !m.OK {
			t.Fatalf("STATUS failed: %s", m.Err)
		}
		if got := m.Result["mode"]; got != ModeServe {
			t.Fatalf("Mode %q: mode = %v, want %q", mode, got, ModeServe)
		}
		if _, ok := m.Result["run"]; ok {
			t.Fatalf("Mode %q: serve STATUS carries a run block: %v", mode, m.Result["run"])
		}
	}
}

// A run daemon reports the phase, the deadline in unix ms, and the awaited paths
// exactly as RunInfo gives them; an empty list stays a list, not null.
func TestStatusRunModeReportsRunBlock(t *testing.T) {
	deadline := time.UnixMilli(1_900_000_000_123)
	info := &RunInfo{Phase: RunPhaseWaiting, Deadline: deadline,
		WaitingFor: []string{"/keys/aws.env", "/keys/gh.txt"}, WaitAny: true}
	n := New(Config{FS: vfs.New(0), Mode: ModeRun, Mounted: func() bool { return true },
		RunInfo: func() *RunInfo { return info }})

	m := call(t, n, rpc.MethodStatus, nil)
	if got := m.Result["mode"]; got != ModeRun {
		t.Fatalf("mode = %v, want run", got)
	}
	run, ok := m.Result["run"].(map[string]any)
	if !ok {
		t.Fatalf("run block missing or wrong type: %#v", m.Result["run"])
	}
	if run["phase"] != RunPhaseWaiting {
		t.Fatalf("phase = %v", run["phase"])
	}
	// JSON numbers decode as float64; this value is exactly representable.
	if got, _ := run["deadline_ms"].(float64); int64(got) != deadline.UnixMilli() {
		t.Fatalf("deadline_ms = %v, want %d", run["deadline_ms"], deadline.UnixMilli())
	}
	wf, _ := run["waiting_for"].([]any)
	if len(wf) != 2 || wf[0] != "/keys/aws.env" || wf[1] != "/keys/gh.txt" {
		t.Fatalf("waiting_for = %#v", run["waiting_for"])
	}
	if run["wait_any"] != true {
		t.Fatalf("wait_any = %v", run["wait_any"])
	}

	info = &RunInfo{Phase: RunPhaseRunning, Deadline: deadline}
	run = call(t, n, rpc.MethodStatus, nil).Result["run"].(map[string]any)
	if run["phase"] != RunPhaseRunning {
		t.Fatalf("phase = %v, want running", run["phase"])
	}
	if wf, ok := run["waiting_for"].([]any); !ok || len(wf) != 0 {
		t.Fatalf("empty waiting_for must encode as [], got %#v", run["waiting_for"])
	}
}

// In run mode a peer_offline presence frame must not arm grace: the run's
// timeout is its lifetime, and a grace card would show the app a countdown of
// days for a process that ends in minutes.
func TestRunModeIgnoresPeerOfflineGrace(t *testing.T) {
	n := New(Config{FS: vfs.New(0), Mode: ModeRun, Grace: time.Hour,
		Lock: func() { t.Error("run-mode node locked on presence") }, Mounted: func() bool { return true }})
	n.onData([]byte(`{"sys":"peer_offline","role":"vault"}`))
	if _, armed, _ := n.GraceState(); armed {
		t.Fatal("peer_offline armed grace in run mode")
	}
	if got := call(t, n, rpc.MethodStatus, nil).Result["grace_armed"]; got != false {
		t.Fatalf("grace_armed = %v, want false", got)
	}

	// The serve daemon keeps its behaviour.
	s := New(Config{FS: vfs.New(0), Grace: time.Hour, Lock: func() {}, Mounted: func() bool { return true }})
	s.onData([]byte(`{"sys":"peer_offline","role":"vault"}`))
	if _, armed, _ := s.GraceState(); !armed {
		t.Fatal("peer_offline no longer arms grace on a serve daemon")
	}
	s.cancelGrace()
}
