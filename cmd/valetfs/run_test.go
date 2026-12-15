package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"

	"github.com/anomalyco/valet-fs/internal/config"
	"github.com/anomalyco/valet-fs/internal/daemon"
	"github.com/anomalyco/valet-fs/internal/hub"
	"github.com/anomalyco/valet-fs/internal/node"
	"github.com/anomalyco/valet-fs/internal/rpc"
	"github.com/anomalyco/valet-fs/internal/session"
	"github.com/anomalyco/valet-fs/internal/transport/ws"
)

// testConfig builds a Config whose every path lands in a temp dir, so nothing a
// test does can touch the real ~/.valetfs.
func testConfig(t *testing.T, extra ...string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	args := append([]string{
		"--dev-addr", "127.0.0.1:0",
		"--mount", filepath.Join(dir, "mnt"),
		"--git-dir", filepath.Join(dir, "git"),
		"--runtime-dir", filepath.Join(dir, "run"),
		"--authorized-vaults", filepath.Join(dir, "authorized_vaults"),
		"--no-runtime-state",
	}, extra...)
	cfg, err := config.Load(args)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return cfg
}

// startRunDaemon brings up the same in-process pieces `run` uses: a MemFS, a
// loopback control API, and (when a link is given) the node behind it.
func startRunDaemon(t *testing.T, cfg *config.Config) *daemon.Daemon {
	t.Helper()
	d, err := daemon.New(cfg)
	if err != nil {
		t.Fatalf("daemon: %v", err)
	}
	if err := d.StartDevAPI(); err != nil {
		t.Fatalf("control api: %v", err)
	}
	if err := d.Mount(); err != nil {
		t.Fatalf("mount: %v", err)
	}
	return d
}

func runNode(d *daemon.Daemon, cfg *config.Config) *node.MemoryNode {
	return node.New(node.Config{
		FS:    d.MemFS(),
		Grace: time.Duration(cfg.GraceSeconds) * time.Second,
		Lock: func() {
			d.MemFS().Wipe()
			_ = d.WipeHistory()
		},
		Mounted: d.Mounted,
		Unmount: func() { _ = d.Unmount() },
		Remount: func() { _ = d.Mount() },
	})
}

// provisionSession stands in for the app's "Provision an agent": it creates the
// session on the hub (daemon role, claim secret) and returns the pieces the
// connection key is made of.
func provisionSession(t *testing.T, hubURL string) (sid, daemonToken, claim string) {
	t.Helper()
	claim, err := ws.NewClaimSecret()
	if err != nil {
		t.Fatalf("claim secret: %v", err)
	}
	body, _ := json.Marshal(map[string]any{
		"role": "daemon", "init": true, "versions": rpc.Supported, "claim_secret": claim,
	})
	resp, err := http.Post(hubURL+"/ws/sessions", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	defer resp.Body.Close()
	var out struct {
		SessionID   string `json:"session_id"`
		DaemonToken string `json:"daemon_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if out.SessionID == "" || out.DaemonToken == "" {
		t.Fatalf("create session: empty response %+v", out)
	}
	return out.SessionID, out.DaemonToken, claim
}

// connectionKey renders the base64url JSON the app hands a person.
func connectionKey(t *testing.T, sid, token, signaling, vaultPub, claim string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"v": 1, "sid": sid, "token": token, "signaling": signaling,
		"vault_pub": vaultPub, "claim": claim,
	})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// dialVault opens the app side of the session as a v2 vault and returns a ready
// client. It is what the phone does: claim, Noise IK against the published key,
// then speak RPC.
func dialVault(t *testing.T, hubURL, sid, claim string, static noise.DHKey) *rpc.Client {
	t.Helper()
	conn, info, err := ws.DialControllerInfo(hubURL, sid, claim)
	if err != nil {
		t.Fatalf("vault dial: %v", err)
	}
	if info.DaemonPubV2 == "" {
		t.Fatal("daemon published no v2 identity")
	}
	pub, err := session.ParsePub(info.DaemonPubV2)
	if err != nil {
		t.Fatalf("daemon pub: %v", err)
	}
	vc, err := session.NewVault(session.Config{
		Inner: conn, SessionID: sid, Static: static, PeerStatic: pub,
	})
	if err != nil {
		t.Fatalf("vault session: %v", err)
	}
	cl := rpc.NewClient(vc)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := vc.Start(ctx); err != nil {
		t.Fatalf("vault handshake: %v", err)
	}
	return cl
}

// newVaultKey generates the vault's long-lived Noise identity once, so the same
// key can go into the connection key and into the vault session.
func newVaultKey(t *testing.T) noise.DHKey {
	t.Helper()
	k, err := session.GenerateStatic()
	if err != nil {
		t.Fatalf("generate static key: %v", err)
	}
	return k
}

func pushEnvFile(t *testing.T, cl *rpc.Client, path, content string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := cl.Call(ctx, rpc.MethodWrite, map[string]any{
		"path":        path,
		"content_b64": base64.StdEncoding.EncodeToString([]byte(content)),
	})
	if err != nil {
		t.Fatalf("push %s: %v", path, err)
	}
}

// full: the whole one-shot path — join the app's session, wait for the push,
// inject it into a child, wipe, and return the child's code. This is the shape
// of `valetfs run --join <KEY> --wait-for fs:/keys/aws.env <fs>/keys/aws.env --
// <command>`.
func TestRunJoinWaitsExecsAndWipes(t *testing.T) {
	hubSrv := httptest.NewServer(hub.New())
	defer hubSrv.Close()

	sid, daemonToken, claim := provisionSession(t, hubSrv.URL)
	vaultKey := newVaultKey(t)
	key := connectionKey(t, sid, daemonToken, hubSrv.URL, session.PubB64(vaultKey.Public), claim)

	cfg := testConfig(t, "--join", key)
	d := startRunDaemon(t, cfg)
	link, err := openWSDaemon(cfg, d, wsOptions{ephemeralV1: true})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	defer link.Close()
	if link.SID != sid {
		t.Fatalf("joined session %q, want %q", link.SID, sid)
	}
	n := runNode(d, cfg)
	link.Attach(n)

	// The phone pushes a dotenv file once it has connected. The delay is what
	// makes this a test of the wait rather than of an already-populated vault.
	cl := dialVault(t, hubSrv.URL, sid, claim, vaultKey)
	go func() {
		time.Sleep(150 * time.Millisecond)
		pushEnvFile(t, cl, "/keys/aws.env", "AWS_KEY=hunter2\n")
	}()

	var out, errOut bytes.Buffer
	task := &runTask{
		FS:       d.MemFS(),
		Addr:     d.ControlAddr(),
		Token:    cfg.ControlToken,
		WaitFor:  []string{"fs:/keys/aws.env"},
		Timeout:  10 * time.Second,
		Bindings: []execBinding{{kind: execKindEnvFile, path: "fs:/keys/aws.env"}},
		Argv:     []string{"sh", "-c", `test "$AWS_KEY" = hunter2`},
		Out:      &out,
		ErrOut:   &errOut,
		Shutdown: d.Shutdown,
	}
	code, err := task.Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v (stderr: %s)", err, errOut.String())
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	// The point of the mode: after it returns, the secret is not in memory.
	if used := d.MemFS().Used(); used != 0 {
		t.Fatalf("vault still holds %d bytes after run", used)
	}
}

// The child's exit code is the command's, unchanged, and the wipe still happens
// on that path.
func TestRunPropagatesChildExitCodeAndWipes(t *testing.T) {
	cfg := testConfig(t)
	cfg.NoServe = true
	d := startRunDaemon(t, cfg)

	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = d.MemFS().MkdirAll("/keys", 0o755)
		if err := d.MemFS().Write("/keys/token.txt", []byte("hunter2"), 0o600); err != nil {
			t.Errorf("seed: %v", err)
		}
	}()

	var errOut bytes.Buffer
	task := &runTask{
		FS:       d.MemFS(),
		Addr:     d.ControlAddr(),
		Token:    cfg.ControlToken,
		WaitFor:  []string{"fs:/keys/token.txt"},
		Timeout:  5 * time.Second,
		Bindings: []execBinding{{kind: execKindValue, name: "S", path: "fs:/keys/token.txt"}},
		Argv:     []string{"sh", "-c", `test -n "$S" && exit 7`},
		ErrOut:   &errOut,
		Shutdown: d.Shutdown,
	}
	code, err := task.Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != 7 {
		t.Fatalf("exit code = %d, want the child's 7", code)
	}
	if used := d.MemFS().Used(); used != 0 {
		t.Fatalf("vault still holds %d bytes after a failed child", used)
	}
}

// Report mode: names and sizes only. A value must never reach the output, since
// that output is exactly what a person or an agent reads and pastes onward.
func TestRunReportModeListsPathsNotContents(t *testing.T) {
	cfg := testConfig(t)
	cfg.NoServe = true
	d := startRunDaemon(t, cfg)

	const secret = "hunter2-very-secret"
	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = d.MemFS().MkdirAll("/keys", 0o755)
		if err := d.MemFS().Write("/keys/secret.txt", []byte(secret), 0o600); err != nil {
			t.Errorf("seed: %v", err)
		}
	}()

	var out, errOut bytes.Buffer
	task := &runTask{
		FS: d.MemFS(), Addr: d.ControlAddr(), Token: cfg.ControlToken,
		Timeout: 5 * time.Second, Out: &out, ErrOut: &errOut, Shutdown: d.Shutdown,
	}
	code, err := task.Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	got := out.String()
	if !strings.Contains(got, "fs:/keys/secret.txt") {
		t.Fatalf("output does not name the file that arrived: %q", got)
	}
	if !strings.Contains(got, "\t19") { // len("hunter2-very-secret")
		t.Fatalf("output does not carry the size: %q", got)
	}
	if strings.Contains(got, secret) {
		t.Fatalf("report mode printed the secret: %q", got)
	}
	if used := d.MemFS().Used(); used != 0 {
		t.Fatalf("vault still holds %d bytes after reporting", used)
	}
}

// A wait that never completes ends in its own exit code, promptly, with the vault
// wiped — the failure mode a script needs to be able to tell apart.
func TestRunTimeoutWipesAndReportsCode3(t *testing.T) {
	cfg := testConfig(t)
	cfg.NoServe = true
	d := startRunDaemon(t, cfg)

	start := time.Now()
	task := &runTask{
		FS: d.MemFS(), Addr: d.ControlAddr(), Token: cfg.ControlToken,
		WaitFor: []string{"fs:/keys/never"}, Timeout: 200 * time.Millisecond,
		Poll: 20 * time.Millisecond, Shutdown: d.Shutdown,
	}
	code, err := task.Run(context.Background())
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took %s; the deadline is not being honoured", elapsed)
	}
	if code != runExitTimeout {
		t.Fatalf("exit code = %d, want %d", code, runExitTimeout)
	}
	if !errors.Is(err, errRunTimeout) {
		t.Fatalf("error = %v, want errRunTimeout", err)
	}
	if used := d.MemFS().Used(); used != 0 {
		t.Fatalf("vault still holds %d bytes after a timeout", used)
	}
}

// --wait-any means the first path that arrives is enough.
func TestRunWaitAnyProceedsOnOnePath(t *testing.T) {
	cfg := testConfig(t)
	cfg.NoServe = true
	d := startRunDaemon(t, cfg)

	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = d.MemFS().MkdirAll("/keys", 0o755)
		if err := d.MemFS().Write("/keys/second.txt", []byte("v"), 0o600); err != nil {
			t.Errorf("seed: %v", err)
		}
	}()

	task := &runTask{
		FS: d.MemFS(), Addr: d.ControlAddr(), Token: cfg.ControlToken,
		WaitFor: []string{"fs:/keys/first.txt", "fs:/keys/second.txt"},
		WaitAny: true, Timeout: 5 * time.Second, Shutdown: d.Shutdown,
	}
	code, err := task.Run(context.Background())
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
}

// Without --wait-any, every listed path has to arrive: a command that injects
// three secrets must not start with two of them.
func TestRunWaitsForAllPathsByDefault(t *testing.T) {
	cfg := testConfig(t)
	cfg.NoServe = true
	d := startRunDaemon(t, cfg)

	go func() {
		time.Sleep(80 * time.Millisecond)
		_ = d.MemFS().MkdirAll("/keys", 0o755)
		_ = d.MemFS().Write("/keys/first.txt", []byte("v"), 0o600)
	}()

	task := &runTask{
		FS: d.MemFS(), Addr: d.ControlAddr(), Token: cfg.ControlToken,
		WaitFor: []string{"fs:/keys/first.txt", "fs:/keys/second.txt"},
		Timeout: 250 * time.Millisecond, Poll: 20 * time.Millisecond, Shutdown: d.Shutdown,
	}
	code, err := task.Run(context.Background())
	if code != runExitTimeout {
		t.Fatalf("exit code = %d, want %d once one of two paths is missing", code, runExitTimeout)
	}
	if !errors.Is(err, errRunTimeout) {
		t.Fatalf("error = %v, want errRunTimeout", err)
	}
}

// The one-shot mode must not claim the runtime.json slot a long-lived daemon is
// using, and must not serve a frontend.
func TestRunConfigDoesNotRecordRuntimeStateOrServe(t *testing.T) {
	// parseRunArgs fills in the same defaults `serve` would, so point every one of
	// them at a temp dir: a test must not create or wipe anything in a real home.
	dir := t.TempDir()
	t.Setenv("VALETFS_MOUNT", filepath.Join(dir, "mnt"))
	t.Setenv("VALETFS_GIT_DIR", filepath.Join(dir, "git"))
	t.Setenv("VALETFS_RUNTIME_DIR", filepath.Join(dir, "run"))
	t.Setenv("VALETFS_AUTHORIZED_VAULTS", filepath.Join(dir, "authorized_vaults"))

	spec, err := parseRunArgs([]string{"--wait-for", "fs:/keys/aws.env", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.cfg.RecordRuntimeState {
		t.Error("run must not write runtime.json")
	}
	if !spec.cfg.NoServe {
		t.Error("run must not mount FUSE or start WebDAV")
	}

	cfg := spec.cfg
	d := startRunDaemon(t, cfg)
	defer func() { _ = d.Shutdown(context.Background()) }()
	if d.Backend() != "none" {
		t.Fatalf("backend = %q, want none", d.Backend())
	}
	if d.WebdavServing() {
		t.Error("run started a WebDAV server")
	}
	if _, err := os.Stat(filepath.Join(cfg.RuntimeDir, "runtime.json")); err == nil {
		t.Error("run wrote runtime.json")
	}
}

// Parsing: options may appear before or after positional paths, `--timeout`
// takes a duration or seconds, and the child's own flags are never eaten.
func TestParseRunArgs(t *testing.T) {
	spec, err := parseRunArgs([]string{
		"--join", "a2V5", "--as", "AWS_ENV", "fs:/keys/aws.env",
		"--wait-for", "fs:/keys/aws.env", "--wait-for", "fs:/keys/sentry.txt",
		"--timeout", "90s",
		"--", "deploy", "--env", "prod",
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.cfg.JoinKey != "a2V5" {
		t.Errorf("join key = %q", spec.cfg.JoinKey)
	}
	if len(spec.waitFor) != 2 {
		t.Errorf("wait-for = %v, want two paths", spec.waitFor)
	}
	if spec.timeout != 90*time.Second {
		t.Errorf("timeout = %s, want 90s", spec.timeout)
	}
	if len(spec.bindings) != 1 || spec.bindings[0].kind != execKindValue ||
		spec.bindings[0].name != "AWS_ENV" || spec.bindings[0].path != "fs:/keys/aws.env" {
		t.Errorf("bindings = %+v", spec.bindings)
	}
	if strings.Join(spec.argv, " ") != "deploy --env prod" {
		t.Errorf("argv = %v", spec.argv)
	}

	// A bare number of seconds is what people type.
	spec, err = parseRunArgs([]string{"--timeout", "120", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.timeout != 120*time.Second {
		t.Errorf("timeout = %s, want 120s", spec.timeout)
	}

	// No command: report mode, with the wait still honoured.
	spec, err = parseRunArgs([]string{"--wait-for", "fs:/x"})
	if err != nil {
		t.Fatal(err)
	}
	if spec.argv != nil || spec.bindings != nil {
		t.Errorf("expected report mode, got argv=%v bindings=%v", spec.argv, spec.bindings)
	}

	// Vault paths with nothing to run is a mistake worth naming.
	if _, err := parseRunArgs([]string{"fs:/keys/aws.env"}); err == nil {
		t.Error("expected an error for paths without a command")
	}
	// Unknown options are refused rather than passed to the child.
	if _, err := parseRunArgs([]string{"--nope", "--", "true"}); err == nil {
		t.Error("expected an error for an unknown option")
	}
	// --dev has no vault to wait for.
	if _, err := parseRunArgs([]string{"--dev", "--", "true"}); err == nil {
		t.Error("expected an error for --dev")
	}
}

// An error message is one of the places a secret escapes: the connection key is
// one, so nothing this command prints about a bad command line may contain it.
func TestParseRunArgsErrorsNeverEchoTheJoinKey(t *testing.T) {
	const key = "S3CR3T-CONNECTION-KEY"
	for _, args := range [][]string{
		{"--join", key, "--nope", "--", "true"},
		{"--join", key, "--timeout", "soon", "--", "true"},
		{"--join", key, "fs:/keys/x"},
	} {
		_, err := parseRunArgs(args)
		if err == nil {
			t.Fatalf("%v: expected an error", args)
		}
		if strings.Contains(err.Error(), key) {
			t.Errorf("%v: the error leaked the connection key: %v", args, err)
		}
	}
}

func TestDurationValue(t *testing.T) {
	var d time.Duration
	v := durationValue{&d}
	for in, want := range map[string]time.Duration{
		"30":  30 * time.Second,
		"90s": 90 * time.Second,
		"2m":  2 * time.Minute,
	} {
		if err := v.Set(in); err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if d != want {
			t.Errorf("%q = %s, want %s", in, d, want)
		}
	}
	for _, bad := range []string{"0", "-5", "soon", "0s"} {
		if err := v.Set(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

// statusConn is a transport.Conn that lets a test ask a node for STATUS the way
// the app does, and read the reply.
type statusConn struct {
	onData func([]byte)
	sent   chan []byte
}

func (c *statusConn) OnData(f func([]byte)) { c.onData = f }
func (c *statusConn) OnOpen(func())         {}
func (c *statusConn) OnClose(func())        {}
func (c *statusConn) Close() error          { return nil }
func (c *statusConn) Send(b []byte) error   { c.sent <- b; return nil }

func (c *statusConn) status(t *testing.T) map[string]any {
	t.Helper()
	req, _ := json.Marshal(rpc.NewRequest(rpc.MethodStatus, nil))
	c.onData(req)
	select {
	case b := <-c.sent:
		m, err := rpc.Decode(b)
		if err != nil || !m.OK {
			t.Fatalf("STATUS reply: %v %s", err, m.Err)
		}
		return m.Result
	case <-time.After(2 * time.Second):
		t.Fatal("no STATUS reply")
	}
	return nil
}

// The app tells a one-shot run apart from a serve daemon by STATUS: mode "run",
// phase "waiting" with the deadline the task will actually time out at and the
// awaited paths in manifest form (no "fs:"), then phase "running" once the push
// has arrived.
func TestRunStatusReportsPhaseDeadlineAndPaths(t *testing.T) {
	cfg := testConfig(t)
	cfg.NoServe = true
	d := startRunDaemon(t, cfg)

	waitFor := []string{"fs:/keys/token.txt", "keys/other.txt"}
	deadline := time.Now().Add(5 * time.Second)
	progress := newRunProgress(waitFor, false, deadline)
	n := node.New(node.Config{FS: d.MemFS(), Mode: node.ModeRun, RunInfo: progress.info, Mounted: d.Mounted})
	conn := &statusConn{sent: make(chan []byte, 1)}
	n.Attach(conn)

	task := &runTask{
		FS: d.MemFS(), Addr: d.ControlAddr(), Token: cfg.ControlToken,
		WaitFor: waitFor, Timeout: 5 * time.Second, Deadline: deadline, Progress: progress,
		Out: io.Discard, ErrOut: io.Discard, Shutdown: d.Shutdown, Poll: 10 * time.Millisecond,
	}
	done := make(chan error, 1)
	go func() { _, err := task.Run(context.Background()); done <- err }()

	time.Sleep(50 * time.Millisecond)
	st := conn.status(t)
	if st["mode"] != "run" {
		t.Fatalf("mode = %v, want run", st["mode"])
	}
	run, _ := st["run"].(map[string]any)
	if run["phase"] != "waiting" {
		t.Fatalf("phase while waiting = %v", run["phase"])
	}
	if got, _ := run["deadline_ms"].(float64); int64(got) != deadline.UnixMilli() {
		t.Fatalf("deadline_ms = %v, want %d", run["deadline_ms"], deadline.UnixMilli())
	}
	wf, _ := run["waiting_for"].([]any)
	if len(wf) != 2 || wf[0] != "/keys/token.txt" || wf[1] != "/keys/other.txt" {
		t.Fatalf("waiting_for = %#v, want manifest paths without fs:", run["waiting_for"])
	}
	if run["wait_any"] != false {
		t.Fatalf("wait_any = %v", run["wait_any"])
	}
	if st["grace_armed"] != false {
		t.Fatalf("grace_armed = %v in run mode", st["grace_armed"])
	}

	_ = d.MemFS().MkdirAll("/keys", 0o755)
	_ = d.MemFS().Write("/keys/token.txt", []byte("a"), 0o600)
	_ = d.MemFS().Write("/keys/other.txt", []byte("b"), 0o600)
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
	run, _ = conn.status(t)["run"].(map[string]any)
	if run["phase"] != "running" {
		t.Fatalf("phase after the wait = %v, want running", run["phase"])
	}
}

// The approve link names the session and the first eight characters of the
// fingerprint the daemon prints at startup, dashes removed and lowercased, on
// the hub's public origin. It carries nothing else.
func TestApproveURL(t *testing.T) {
	pub := bytes.Repeat([]byte{7}, 32)
	fp := session.Fingerprint(pub) // e.g. ABCD-EFGH-IJKL-MNOP
	want := strings.ToLower(strings.ReplaceAll(fp, "-", ""))[:8]
	if got := approveFingerprintPrefix(pub); got != want {
		t.Fatalf("prefix = %q, want %q (from %s)", got, want, fp)
	}
	got := approveURL("https://hub.example/", "sess01", pub)
	if got != "https://hub.example/go/sess01?d="+want {
		t.Fatalf("approveURL = %q", got)
	}
	if approveURL("", "sess01", pub) != "" || approveURL("https://hub.example", "", pub) != "" {
		t.Fatal("approveURL must be empty without an origin or a session")
	}
}

// When the push arrives, the run says how: the person's tap, auto-approve, or
// unknown for an older vault that does not say.
func TestRunReportsHowThePushArrived(t *testing.T) {
	for _, tc := range []struct{ by, want string }{
		{node.PushedManual, "run: received a push (manual)"},
		{node.PushedAuto, "run: received a push (auto-approve)"},
		{"", "run: received a push (unknown)"},
	} {
		cfg := testConfig(t)
		cfg.NoServe = true
		d := startRunDaemon(t, cfg)
		progress := newRunProgress(nil, false, time.Now().Add(5*time.Second))
		var errOut bytes.Buffer
		task := &runTask{
			FS: d.MemFS(), Addr: d.ControlAddr(), Token: cfg.ControlToken,
			Timeout: 5 * time.Second, Progress: progress,
			Out: io.Discard, ErrOut: &errOut, Shutdown: d.Shutdown, Poll: 10 * time.Millisecond,
		}
		if tc.by != "" {
			progress.pushed(tc.by)
		}
		done := make(chan error, 1)
		go func() { _, err := task.Run(context.Background()); done <- err }()
		time.Sleep(50 * time.Millisecond)
		_ = d.MemFS().Write("/k.txt", []byte("a"), 0o600)
		if err := <-done; err != nil {
			t.Fatalf("run: %v", err)
		}
		if !strings.Contains(errOut.String(), tc.want) {
			t.Fatalf("stderr = %q, want %q", errOut.String(), tc.want)
		}
		wantBy := tc.by
		if wantBy == "" {
			wantBy = node.PushedUnknown
		}
		if got := progress.info().PushedBy; got != wantBy {
			t.Fatalf("RunInfo.PushedBy = %q, want %q", got, wantBy)
		}
	}
}

// --print-approve-url works the link out before anything connects, and it is
// the very link the run that follows prints once it has joined: same session,
// same identity (from the key file it creates), same origin.
func TestPrintApproveURLMatchesTheRun(t *testing.T) {
	hubSrv := httptest.NewServer(hub.New())
	defer hubSrv.Close()

	sid, daemonToken, claim := provisionSession(t, hubSrv.URL)
	vaultKey := newVaultKey(t)
	key := connectionKey(t, sid, daemonToken, hubSrv.URL, session.PubB64(vaultKey.Public), claim)
	keyFile := filepath.Join(t.TempDir(), "run.key")

	spec, err := parseRunArgs([]string{"--join", key, "--resume-key-file", keyFile,
		"--wait-for", "fs:/keys/a.env", "--print-approve-url", "--", "true"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !spec.printURL {
		t.Fatal("--print-approve-url was not recorded")
	}
	predicted, err := predictApproveURL(spec.cfg)
	if err != nil {
		t.Fatalf("predict: %v", err)
	}
	if !strings.Contains(predicted, "/go/"+sid+"?d=") {
		t.Fatalf("predicted %q does not name session %s", predicted, sid)
	}

	cfg := testConfig(t, "--join", key, "--resume-key-file", keyFile)
	d := startRunDaemon(t, cfg)
	link, err := openWSDaemon(cfg, d, wsOptions{ephemeralV1: true})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	defer link.Close()
	if got := approveURL(ws.HubPublicOrigin(link.Signaling), link.SID, link.static.Public); got != predicted {
		t.Fatalf("run prints %q, --print-approve-url printed %q", got, predicted)
	}
}

// Without a key file each run is a new identity, so no link can be known in
// advance; that is an error, not a link that names a daemon that never comes.
func TestPrintApproveURLNeedsKeyFileAndJoin(t *testing.T) {
	if _, err := predictApproveURL(testConfig(t, "--join", "eyJ2IjoyfQ")); err == nil ||
		!strings.Contains(err.Error(), "--resume-key-file") {
		t.Fatalf("err = %v, want one naming --resume-key-file", err)
	}
	if _, err := predictApproveURL(testConfig(t)); err == nil || !strings.Contains(err.Error(), "--join") {
		t.Fatalf("err = %v, want one naming --join", err)
	}
}
