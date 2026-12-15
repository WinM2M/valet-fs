package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/anomalyco/valet-fs/internal/config"
	"github.com/anomalyco/valet-fs/internal/daemon"
	"github.com/anomalyco/valet-fs/internal/hardening"
	"github.com/anomalyco/valet-fs/internal/node"
	"github.com/anomalyco/valet-fs/internal/session"
	"github.com/anomalyco/valet-fs/internal/transport/ws"
	"github.com/anomalyco/valet-fs/internal/vfs"
)

// `run` is serve with an ending.
//
// A daemon that waits for SIGTERM is the wrong shape for a machine that runs one
// command at a time: nothing tells it when to stop, so either it never exits or
// somebody kills it and hopes the wipe happened. `run` inverts that: it joins the
// session the app provisioned, waits until the vault data it was promised has
// actually arrived, uses it once in a child process, wipes, and exits with that
// child's exit code.
//
// It also refuses two things the long-lived daemon does, on purpose:
//
//   - No host-visible frontend (no FUSE mount, no WebDAV server). The only reader
//     is the child; a socket serving every secret for the length of one command is
//     exposure with nothing to show for it.
//   - No runtime.json, and no grace timer. runtime.json is how a *long-lived*
//     daemon advertises its address; writing it here would let a two-minute
//     process overwrite the file a real daemon's CLI depends on. The lifetime is
//     the timeout, so a countdown would be a second, competing clock.

const (
	// runDefaultTimeout bounds the wait for the push. Long enough for a person to
	// pick up the phone and tap, short enough that an unattended script does not
	// hang for an hour on a key that was never provisioned.
	runDefaultTimeout = 2 * time.Minute

	// runExitTimeout is distinct from 1 so a caller can tell "nothing arrived"
	// (retry, or ask the person to push) from "the command failed" (read its
	// output) without parsing English.
	runExitTimeout = 3

	// runExitInterrupted matches what a shell reports for a process ended by
	// SIGINT (128+2), so a wrapper's own exit-code handling stays conventional.
	runExitInterrupted = 130
)

// errRunTimeout and errRunInterrupted are outcomes, not faults: each has its own
// exit code and its own one-line explanation.
var (
	errRunTimeout     = errors.New("timed out waiting for the vault")
	errRunInterrupted = errors.New("interrupted")
)

// runSpec is one parsed `valetfs run` command line.
type runSpec struct {
	cfg     *config.Config
	waitFor []string
	waitAny bool
	timeout time.Duration
	// bindings and argv are the exec half, already parsed: what to inject and
	// what to run. A nil argv means report mode — wait, say what arrived, exit.
	bindings []execBinding
	argv     []string
	keepNL   bool
	// printURL is --print-approve-url: print the approve link and exit without
	// joining, waiting or running anything.
	printURL bool
}

func run(args []string) {
	if wantsHelp(args) {
		printRunHelp(os.Stdout)
		return
	}
	spec, err := parseRunArgs(args)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "valetfs run: %v\n", err)
		os.Exit(2)
	}
	cfg := spec.cfg

	if spec.printURL {
		u, err := predictApproveURL(cfg)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "valetfs run: --print-approve-url: %v\n", err)
			os.Exit(2)
		}
		fmt.Println(u)
		return
	}

	// Before any secret can exist in this process. Wiping the heap on lock only
	// covers secrets that are already meant to be gone.
	hr := hardening.Apply()
	if hr.MemoryLocked && hr.DumpsDisabled {
		log.Println("valetfs: memory locked; core dumps and same-uid ptrace disabled")
	} else {
		log.Printf("valetfs: process hardening incomplete (memory_locked=%t dumps_disabled=%t)",
			hr.MemoryLocked, hr.DumpsDisabled)
	}
	for _, note := range hr.Notes {
		log.Printf("valetfs: %s", note)
	}

	// The change-history repo is a shared on-disk directory by default, and
	// Shutdown wipes it. A run that borrowed a long-lived daemon's would delete
	// that daemon's history out from under it, so this one gets its own.
	gitDir, err := os.MkdirTemp("", "valetfs-run-git-")
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "valetfs run: temp git dir: %v\n", err)
		os.Exit(1)
	}
	cfg.GitTempDir = gitDir

	d, err := daemon.New(cfg)
	if err != nil {
		_ = os.RemoveAll(gitDir)
		_, _ = fmt.Fprintf(os.Stderr, "valetfs run: init: %v\n", err)
		os.Exit(1)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	if err := d.StartDevAPI(); err != nil {
		_ = os.RemoveAll(gitDir)
		_, _ = fmt.Fprintf(os.Stderr, "valetfs run: control api: %v\n", err)
		os.Exit(1)
	}

	// Mounted, so the app's push is met by a daemon that says it is serving. With
	// NoServe there is no frontend behind the flag; STATUS is the only thing that
	// reads it, and "locked" is the state the app is least likely to have been
	// tested against.
	if err := d.Mount(); err != nil {
		_ = os.RemoveAll(gitDir)
		_, _ = fmt.Fprintf(os.Stderr, "valetfs run: mount: %v\n", err)
		os.Exit(1)
	}

	link, err := openWSDaemon(cfg, d, wsOptions{ephemeralV1: true})
	if err != nil {
		shutdownDaemon(d)
		_ = os.RemoveAll(gitDir)
		_, _ = fmt.Fprintf(os.Stderr, "valetfs run: %v\n", err)
		os.Exit(1)
	}

	// The wait's clock starts here, before the node can answer STATUS, so the
	// first STATUS the app sees already carries the real deadline and the task
	// below times out at exactly the instant the app is counting down to.
	deadline := time.Now().Add(spec.timeout)
	progress := newRunProgress(spec.waitFor, spec.waitAny, deadline)

	n := node.New(node.Config{
		FS:    d.MemFS(),
		Grace: time.Duration(cfg.GraceSeconds) * time.Second,
		// Mode run makes STATUS say what this process is (instead of looking like
		// a serve daemon on a host with no frontend) and keeps hub presence from
		// arming a grace countdown; RunInfo feeds the app's waiting banner.
		Mode:     node.ModeRun,
		RunInfo:  progress.info,
		PushedBy: progress.pushed,
		Lock: func() {
			// An explicit LOCK from the app still means what it means: wipe. The
			// wait below then times out, which is the honest report.
			log.Println("valetfs: remote lock; wiping")
			d.MemFS().Wipe()
			_ = d.WipeHistory()
		},
		Mounted: d.Mounted,
		Unmount: func() { _ = d.Unmount() },
		Remount: func() { _ = d.Mount() },
		Serving: func() node.ServeInfo {
			return node.ServeInfo{
				Backend:       d.Backend(),
				FuseActive:    d.FuseActive(),
				FuseError:     d.FuseError(),
				WebdavServing: d.WebdavServing(),
				WebdavAddr:    d.WebdavAddr(),
			}
		},
	})
	// Deliberately no ArmGrace: the timeout is what ends this process, and a
	// grace countdown running beside it would only decide *when* the wipe happens,
	// not whether.
	link.Attach(n)

	// Say what is being waited for. Silence here is the worst possible behaviour:
	// an agent cannot tell "waiting for the person to tap" from "hung", and a
	// person cannot tell whether the key they pasted was even accepted.
	if len(spec.waitFor) > 0 {
		log.Printf("run: waiting up to %s for %s", spec.timeout, strings.Join(displayVaultPaths(spec.waitFor), ", "))
	} else {
		log.Printf("run: waiting up to %s for the first push from your vault (the whole vault)", spec.timeout)
	}

	// The approve link (docs/approve-link.md): where a person taps to see this
	// request on their vault and approve it. It names the session and a prefix
	// of this daemon's fingerprint, and carries no secret. The host is the one
	// the hub says it is reached by, so a session that joined through an older
	// hostname still prints the canonical one. Asked off the main path: the
	// wait below takes its baseline right away, so a vault that pushes while the
	// hub is slow to answer is never mistaken for what was already there.
	go func() {
		if u := approveURL(ws.HubPublicOrigin(link.Signaling), link.SID, link.static.Public); u != "" {
			progress.setApproveURL(u)
			log.Printf("run: approve on your vault: %s", u)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case s := <-sigCh:
			log.Printf("run: received %s; wiping and exiting", s)
			cancel()
		case <-ctx.Done():
		}
	}()

	task := &runTask{
		FS:       d.MemFS(),
		Addr:     d.ControlAddr(),
		Token:    cfg.ControlToken,
		WaitFor:  spec.waitFor,
		WaitAny:  spec.waitAny,
		Timeout:  spec.timeout,
		Deadline: deadline,
		Progress: progress,
		Bindings: spec.bindings,
		Argv:     spec.argv,
		KeepNL:   spec.keepNL,
		Out:      os.Stdout,
		ErrOut:   os.Stderr,
		Shutdown: d.Shutdown,
	}
	code, err := task.Run(ctx)
	cancel()
	signal.Stop(sigCh)
	// The hub socket is closed by exiting, not here: calling link.Close() would
	// run the reconnect handler, which spends thirty seconds trying to rejoin a
	// session this process is deliberately leaving.
	// task.Run already shut the daemon down (wipe included); this only clears the
	// private history directory it was given.
	_ = os.RemoveAll(gitDir)

	if err != nil {
		switch {
		case errors.Is(err, errRunInterrupted):
			_, _ = fmt.Fprintln(os.Stderr, "valetfs run: interrupted; nothing was executed and the vault was wiped")
			os.Exit(runExitInterrupted)
		case errors.Is(err, errRunTimeout):
			_, _ = fmt.Fprintf(os.Stderr, "valetfs run: %v. Nothing was executed; the vault was wiped. "+
				"Re-run once the app has pushed, or check that the connection key belongs to this session.\n", err)
			os.Exit(runExitTimeout)
		default:
			_, _ = fmt.Fprintf(os.Stderr, "valetfs run: %v\n", err)
			os.Exit(1)
		}
	}
	os.Exit(code)
}

func shutdownDaemon(d *daemon.Daemon) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.Shutdown(ctx); err != nil {
		log.Printf("valetfs: shutdown error: %v", err)
	}
}

// parseRunArgs splits the command line at the first bare `--` and parses what is
// before it with the daemon's own flag set plus the wait and exec ones.
func parseRunArgs(args []string) (*runSpec, error) {
	head, tail := splitChildCommand(args)

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg := config.Bind(fs)

	var (
		waitFor  stringList
		waitAny  bool
		timeout  = runDefaultTimeout
		envFiles stringList
		asValues stringList
		asFiles  stringList
		keepNL   bool
		printURL bool
	)
	fs.Var(&waitFor, "wait-for", "vault path that must appear before proceeding (repeatable; all must arrive)")
	fs.BoolVar(&waitAny, "wait-any", false, "proceed as soon as any one --wait-for path appears")
	fs.Var(durationValue{&timeout}, "timeout", "how long to wait for the push (2m|120s|120)")
	fs.Var(&envFiles, "env", "inject every KEY=VALUE from this vault path")
	fs.Var(&asValues, "as", "inject this vault path's body as NAME (NAME=fs:/path, or NAME then path)")
	fs.Var(&asFiles, "as-file", "materialise this vault path and set NAME to the file (NAME=fs:/path)")
	fs.BoolVar(&keepNL, "keep-newline", false, "keep a trailing newline on --as values")
	fs.BoolVar(&printURL, "print-approve-url", false, "print the approve link this run will use, then exit without joining")

	flagArgs, positional, err := collectFlagArgs(fs, head)
	if err != nil {
		return nil, err
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	if cfg.Dev {
		return nil, errors.New("--dev has no vault to wait for: run needs the ws transport and a --join key")
	}

	// A one-shot run never serves a host-visible frontend and never claims the
	// runtime.json slot a long-lived daemon is using.
	cfg.NoServe = true
	cfg.NoRuntimeState = true
	if err := cfg.Finish(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		return nil, errors.New("--timeout must be positive")
	}

	// Rebuild an exec-style argument list so the injection semantics (env file vs
	// --as vs --as-file, name-only bindings consuming paths in order) are the ones
	// `exec` already implements, rather than a second, subtly different parser.
	var execArgs []string
	for _, v := range asValues {
		execArgs = append(execArgs, "--as="+v)
	}
	for _, v := range asFiles {
		execArgs = append(execArgs, "--as-file="+v)
	}
	for _, v := range envFiles {
		execArgs = append(execArgs, "--env="+v)
	}
	if keepNL {
		execArgs = append(execArgs, "--keep-newline")
	}
	execArgs = append(execArgs, positional...)

	spec := &runSpec{
		cfg:      cfg,
		waitFor:  waitFor,
		waitAny:  waitAny,
		timeout:  timeout,
		keepNL:   keepNL,
		printURL: printURL,
	}
	if len(tail) == 0 {
		if len(execArgs) > 0 {
			return nil, errors.New("vault paths were given to inject but no command follows them; " +
				"write `-- <command> [args...]`, or drop the paths to just report what arrived")
		}
		return spec, nil
	}
	if len(execArgs) > 0 {
		execArgs = append(execArgs, "--")
		execArgs = append(execArgs, tail...)
		bindings, argv, keepNL, err := parseExecArgs(execArgs)
		if err != nil {
			return nil, err
		}
		spec.bindings, spec.argv, spec.keepNL = bindings, argv, keepNL
		return spec, nil
	}
	// A command with no vault paths to inject is still a legitimate one-shot: wait
	// for the push, then run something that reads it some other way (a WebDAV-free
	// check, a signal to another process, a command with its own file handle).
	spec.argv, spec.keepNL = tail, keepNL
	return spec, nil
}

// splitChildCommand splits at the first bare "--". Everything after it is the
// child command, untouched: the child gets its own `--`.
func splitChildCommand(args []string) (head, tail []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

// collectFlagArgs rearranges a command line so the flag package can parse it and
// no value is ever mistaken for a positional argument, whichever order the
// person wrote things in.
//
// Without this, `run --as KEY fs:/keys/x --wait-for fs:/keys/y -- cmd` would stop
// parsing at fs:/keys/x and hand `--wait-for ...` to the child, silently dropping
// the wait. The flag set itself supplies each flag's arity, so this does not keep
// a second list of flags that could fall out of date.
func collectFlagArgs(fs *flag.FlagSet, args []string) (flags, positional []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			// A second separator belongs to the child command; nothing after it is
			// this program's business.
			positional = append(positional, args[i:]...)
			break
		}
		if a == "-" || !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		inline := false
		if j := strings.Index(name, "="); j >= 0 {
			name, inline = name[:j], true
		}
		f := fs.Lookup(name)
		if f == nil {
			return nil, nil, fmt.Errorf("unknown option %s", a)
		}
		flags = append(flags, a)
		if inline || isBoolFlag(f.Value) {
			continue
		}
		if i+1 >= len(args) {
			return nil, nil, fmt.Errorf("%s needs a value", a)
		}
		i++
		flags = append(flags, args[i])
	}
	return flags, positional, nil
}

func isBoolFlag(v flag.Value) bool {
	b, ok := v.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// stringList collects a repeatable flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// durationValue accepts a Go duration ("90s", "2m") or a bare number of seconds
// ("120"). Both are what people type; refusing the second one makes the error
// message the only place they learn the difference.
type durationValue struct{ d *time.Duration }

func (v durationValue) String() string { return v.d.String() }

func (v durationValue) Set(s string) error {
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 {
			return errors.New("must be positive")
		}
		*v.d = time.Duration(n) * time.Second
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	if d <= 0 {
		return errors.New("must be positive")
	}
	*v.d = d
	return nil
}

// displayVaultPaths normalises paths for a message without ever quoting a value:
// a path is metadata, its contents are the secret.
func displayVaultPaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, "fs:/"+toFSPathArg(p))
	}
	return out
}

// runTask is the body of a one-shot run: wait for the push, then either inject
// what arrived into a child command or report what arrived, then wipe.
//
// It is separate from the process plumbing (flags, signals, exit codes) so it can
// be tested against a MemFS and a local control API without a hub, a join key, or
// an os.Exit.
type runTask struct {
	FS      *vfs.MemFS
	Addr    string
	Token   string
	WaitFor []string
	WaitAny bool
	Timeout time.Duration
	// Deadline, when set, is when the wait gives up, overriding now+Timeout. The
	// caller sets it when it has already told someone (STATUS) what the deadline
	// is, so the two cannot drift apart.
	Deadline time.Time
	// Progress, when set, is told when the wait starts and ends so STATUS can
	// report the phase. Optional; tests without a node leave it nil.
	Progress *runProgress
	// Bindings and Argv are the exec half, already parsed. A nil Argv means
	// report mode.
	Bindings []execBinding
	Argv     []string
	KeepNL   bool
	Out      io.Writer
	ErrOut   io.Writer
	// Shutdown unmounts and wipes. It runs on every path out of Run, including
	// the timeout, so "nothing was executed" never means "the secrets are still
	// in memory".
	Shutdown func(context.Context) error
	// Poll is the wait poll interval; 50ms when unset.
	Poll time.Duration
}

// Run waits, acts, wipes, and returns the exit code the process should use.
func (t *runTask) Run(ctx context.Context) (int, error) {
	out, errOut := t.Out, t.ErrOut
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	poll := t.Poll
	if poll <= 0 {
		poll = 50 * time.Millisecond
	}

	// Everything already in the vault at the start is the reference point: what
	// arrived is what is new after it. A real run starts empty, so this only
	// matters for a resumed identity that somehow arrived populated.
	baseline := newRunBaseline(t.FS)

	if t.Shutdown != nil {
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := t.Shutdown(sctx); err != nil {
				_, _ = fmt.Fprintf(errOut, "run: shutdown: %v\n", err)
			}
		}()
	}

	deadline := t.Deadline
	if deadline.IsZero() {
		deadline = time.Now().Add(t.Timeout)
	}
	t.Progress.waiting(deadline)
	for !baseline.satisfied(t.FS, t.WaitFor, t.WaitAny) {
		if !time.Now().Before(deadline) {
			if len(t.WaitFor) == 0 {
				return runExitTimeout, fmt.Errorf("%w: no push from the app arrived within %s",
					errRunTimeout, t.Timeout)
			}
			return runExitTimeout, fmt.Errorf("%w: %s did not appear within %s",
				errRunTimeout, strings.Join(displayVaultPaths(t.WaitFor), ", "), t.Timeout)
		}
		select {
		case <-ctx.Done():
			return runExitInterrupted, errRunInterrupted
		case <-time.After(poll):
		}
	}

	// Say how the keys arrived, before anything else happens: whoever started
	// this run should be able to tell a push the person tapped from one the
	// vault sent on its own.
	if t.Progress != nil {
		_, _ = fmt.Fprintf(errOut, "run: received a push (%s)\n", pushedByLabel(t.Progress.pushedBy()))
	}

	// The wait is over. "running" from here on, in report mode too: the
	// countdown no longer applies and the process is about to exit, which is
	// what the app takes as completion.
	t.Progress.running()

	if t.Argv == nil {
		// Report mode: names and sizes, never contents. This is the answer to
		// "did the push arrive, and what came with it?" that a person or an agent
		// can safely read out loud.
		entries := baseline.newEntries(t.FS)
		if len(entries) == 0 {
			// Nothing changed since the wait started, but the caller asked about
			// specific paths: report those rather than say "nothing", which would
			// read like the push never happened.
			entries = namedEntries(t.FS, t.WaitFor)
		}
		for _, e := range entries {
			_, _ = fmt.Fprintf(out, "fs:%s\t%d\n", e.Path, e.Size)
		}
		if len(entries) == 0 {
			_, _ = fmt.Fprintln(errOut, "run: the wait is over but nothing new is in the vault")
		}
		return 0, nil
	}

	// A local control API on loopback answers in milliseconds; the timeout is a
	// guard against a wedged process, not a transfer budget.
	client := &http.Client{Timeout: 30 * time.Second}
	code, err := execChild(client, "http://"+t.Addr, t.Token, t.Bindings, t.Argv, t.KeepNL)
	if err != nil {
		return 1, err
	}
	return code, nil
}

// runBaseline is what the vault held before the wait, so "what arrived" can be
// answered without confusing it with what was already there.
type runBaseline struct {
	sha     map[string]string
	version int64
}

func newRunBaseline(fs *vfs.MemFS) runBaseline {
	b := runBaseline{sha: map[string]string{}, version: fs.Version()}
	for _, e := range fs.Manifest() {
		b.sha[e.Path] = e.SHA
	}
	return b
}

// satisfied reports whether the wait is over.
//
// With paths, it waits for ALL of them unless --wait-any was given: a command
// that injects three secrets needs all three, and proceeding on the first one
// would hand it a truncated environment. Without paths, it waits for any file to
// arrive — a daemon that starts empty has nothing else to watch.
func (b runBaseline) satisfied(fs *vfs.MemFS, waitFor []string, waitAny bool) bool {
	if len(waitFor) == 0 {
		return len(b.newEntries(fs)) > 0
	}
	for _, p := range waitFor {
		_, err := fs.Stat(toFSPathArg(p))
		present := err == nil
		if waitAny && present {
			return true
		}
		if !waitAny && !present {
			return false
		}
	}
	return !waitAny
}

// newEntries lists the files that were not there before the wait (or whose
// contents changed), in the state they are in now.
func (b runBaseline) newEntries(fs *vfs.MemFS) []vfs.ManifestEntry {
	var out []vfs.ManifestEntry
	for _, e := range fs.Manifest() {
		if prev, ok := b.sha[e.Path]; ok && prev == e.SHA {
			continue
		}
		out = append(out, e)
	}
	return out
}

// namedEntries resolves specific vault paths to name-and-size entries from the
// manifest, which never carries file bodies.
func namedEntries(fs *vfs.MemFS, paths []string) []vfs.ManifestEntry {
	want := make(map[string]bool, len(paths))
	for _, p := range paths {
		want["/"+toFSPathArg(p)] = true
	}
	var out []vfs.ManifestEntry
	for _, e := range fs.Manifest() {
		if want[e.Path] {
			out = append(out, e)
		}
	}
	return out
}

// runProgress is the one-shot run's state as STATUS reports it. The task writes
// it from its own goroutine while the node reads it from the transport's, hence
// the lock.
type runProgress struct {
	mu         sync.Mutex
	phase      string
	deadline   time.Time
	waitingFor []string
	waitAny    bool
	// approveURL is the link printed for the person; empty until it is built.
	approveURL string
	// pushedByV is how the last push arrived (node.PushedManual, PushedAuto or
	// PushedUnknown); empty before any push.
	pushedByV string
}

// newRunProgress starts in the waiting phase with the paths normalised to the
// manifest form the app already uses ("/keys/aws.env"): the app compares them
// against its own vault listing, which never carries the CLI's "fs:" prefix.
func newRunProgress(waitFor []string, waitAny bool, deadline time.Time) *runProgress {
	paths := make([]string, 0, len(waitFor))
	for _, p := range waitFor {
		paths = append(paths, "/"+toFSPathArg(p))
	}
	return &runProgress{phase: node.RunPhaseWaiting, deadline: deadline, waitingFor: paths, waitAny: waitAny}
}

// waiting (re)enters the waiting phase with the given deadline. Nil-safe.
func (p *runProgress) waiting(deadline time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.phase, p.deadline = node.RunPhaseWaiting, deadline
	p.mu.Unlock()
}

// running marks the wait as over. Nil-safe.
func (p *runProgress) running() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.phase = node.RunPhaseRunning
	p.mu.Unlock()
}

// info is the node.Config.RunInfo callback. It returns a copy so the node never
// holds a slice this struct could later change.
func (p *runProgress) info() *node.RunInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return &node.RunInfo{
		Phase:      p.phase,
		Deadline:   p.deadline,
		WaitingFor: append([]string{}, p.waitingFor...),
		WaitAny:    p.waitAny,
		ApproveURL: p.approveURL,
		PushedBy:   p.pushedByLocked(),
	}
}

// setApproveURL records the link STATUS reports. Nil-safe.
func (p *runProgress) setApproveURL(u string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.approveURL = u
	p.mu.Unlock()
}

// pushed is the node.Config.PushedBy callback. Nil-safe.
func (p *runProgress) pushed(by string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.pushedByV = by
	p.mu.Unlock()
}

// pushedBy reports how the last push arrived; node.PushedUnknown before any.
func (p *runProgress) pushedBy() string {
	if p == nil {
		return node.PushedUnknown
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pushedByLocked()
}

func (p *runProgress) pushedByLocked() string {
	if p.pushedByV == "" {
		return node.PushedUnknown
	}
	return p.pushedByV
}

// pushedByLabel is the word the "received a push" line uses.
func pushedByLabel(by string) string {
	switch by {
	case node.PushedManual:
		return "manual"
	case node.PushedAuto:
		return "auto-approve"
	}
	return "unknown"
}

// predictApproveURL is --print-approve-url: the link a run with the same
// --join and --resume-key-file prints after it joins, worked out before
// anything connects. Everything in it is already on this machine: the session
// id is in the connection key, the fingerprint is that of the identity in the
// key file, and the origin is what the hub publishes. So an agent can show the
// person the link first and start the wait second, instead of reading it from a
// process it has put in the background.
//
// Without --resume-key-file every run makes a new identity, so the link
// printed now would name a daemon that never connects; that is refused rather
// than printed. A key file that does not exist yet is created here, which is
// exactly what the following run would have done.
func predictApproveURL(cfg *config.Config) (string, error) {
	if cfg.JoinKey == "" {
		return "", errors.New("needs the --join key the run will use")
	}
	if cfg.ResumeKeyFile == "" {
		return "", errors.New("needs --resume-key-file: without it each run has a new identity, so no link can be known in advance")
	}
	key, err := decodeJoinKey(cfg.JoinKey)
	if err != nil {
		return "", fmt.Errorf("invalid --join key: %w", err)
	}
	signaling := key.Signaling
	if signaling == "" {
		signaling = cfg.SignalingURL
	}
	ws.SetAllowInsecure(cfg.InsecureSignaling)
	static, _, err := session.LoadOrGenerateStatic(noiseKeyFile(cfg))
	if err != nil {
		return "", fmt.Errorf("noise key file: %w", err)
	}
	u := approveURL(ws.HubPublicOrigin(signaling), key.SID, static.Public)
	if u == "" {
		return "", errors.New("the connection key names no hub or session")
	}
	return u, nil
}

// approveURL builds https://<origin>/go/<session-id>?d=<fp-prefix>, the link
// specified in docs/approve-link.md. Empty when the origin or session is
// unknown, in which case nothing is printed rather than a broken link.
func approveURL(origin, sid string, daemonPub []byte) string {
	if origin == "" || sid == "" || len(daemonPub) == 0 {
		return ""
	}
	q := url.Values{"d": {approveFingerprintPrefix(daemonPub)}}
	return strings.TrimRight(origin, "/") + "/go/" + url.PathEscape(sid) + "?" + q.Encode()
}

// approveFingerprintPrefix is the first eight characters of the fingerprint
// the daemon prints at startup ("Daemon identity fingerprint: ABCD-EFGH-…"),
// dashes removed and lowercased: enough for a vault to tell this daemon from
// another without making the link long.
func approveFingerprintPrefix(pub []byte) string {
	return strings.ToLower(normaliseFingerprint(session.Fingerprint(pub)))[:8]
}
