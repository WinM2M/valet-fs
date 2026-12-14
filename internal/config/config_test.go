package config

import "testing"

// Load is the entry point every command goes through, and the flag set is shared
// between `serve` and `run`. These pin the parts of it that have to keep meaning
// the same thing after that split.
func TestLoadDefaultsAndQuota(t *testing.T) {
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.QuotaBytes != 5*1024*1024 {
		t.Errorf("default quota = %d, want 5 MiB", cfg.QuotaBytes)
	}
	if cfg.Transport != "ws" {
		t.Errorf("transport = %q, want ws", cfg.Transport)
	}
	if cfg.GraceSeconds != 300 {
		t.Errorf("grace = %d, want 300", cfg.GraceSeconds)
	}
	// A daemon on the default loopback address advertises itself to the CLI.
	if !cfg.RecordRuntimeState {
		t.Error("expected runtime.json to be recorded by default")
	}

	cfg, err = Load([]string{"--quota-mb", "7"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.QuotaBytes != 7*1024*1024 {
		t.Errorf("quota = %d, want 7 MiB", cfg.QuotaBytes)
	}
}

// A join key is a ws-only flow, and saying so is cheaper than letting it fail
// later in a WebRTC bootstrap.
func TestJoinImpliesWS(t *testing.T) {
	cfg, err := Load([]string{"--transport", "webrtc", "--join", "abc"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "ws" {
		t.Errorf("transport = %q, want ws", cfg.Transport)
	}
}

// The one-shot mode must not claim the runtime.json slot a long-lived daemon is
// using, and --no-serve is how it says it needs no frontend.
func TestNoRuntimeStateAndNoServe(t *testing.T) {
	cfg, err := Load([]string{"--no-runtime-state", "--no-serve"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RecordRuntimeState {
		t.Error("--no-runtime-state must stop the write")
	}
	if !cfg.NoServe {
		t.Error("--no-serve was not applied")
	}
}

// A fixed --dev-addr is the other way a daemon opts out of runtime.json: the
// file names an ephemeral port, so a fixed one is not something to publish.
func TestFixedAddrDoesNotRecordRuntimeState(t *testing.T) {
	cfg, err := Load([]string{"--dev-addr", "127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RecordRuntimeState {
		t.Error("a fixed control address should not be recorded")
	}
}

func TestControlTokenIsGeneratedWhenAbsent(t *testing.T) {
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ControlToken) != 32 {
		t.Errorf("control token = %q, want 16 random bytes as hex", cfg.ControlToken)
	}
	other, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if other.ControlToken == cfg.ControlToken {
		t.Error("two daemons were given the same control token")
	}
}
