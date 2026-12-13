// Package config handles CLI flags and environment variable parsing for valetd.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/joho/godotenv"
)

// Config holds runtime configuration for the daemon.
type Config struct {
	// Dev enables development mode (no WebRTC, local HTTP control API).
	Dev bool

	// MountPoint is the path where the in-memory VFS will be mounted.
	MountPoint string

	// DevAPIAddr is the address the local control HTTP server listens on in --dev mode.
	DevAPIAddr string

	// ControlToken authenticates local control API and CLI calls.
	ControlToken string

	// RuntimeDir stores runtime state files (ports/tokens/urls) for local CLI.
	RuntimeDir string

	// WebdavAddr is the bind address for the always-on WebDAV server.
	// Default uses an ephemeral loopback port.
	WebdavAddr string

	// WebdavDisabled disables the WebDAV server when true.
	WebdavDisabled bool

	// WebdavAllowRemote permits binding the WebDAV server to a non-loopback
	// address. Off by default: the server serves every secret in the vault, so
	// exposing it to the network must be a deliberate act.
	WebdavAllowRemote bool

	// SignalingURL is the Cloudflare Worker signaling endpoint for production mode.
	SignalingURL string

	// GitTempDir is the path used for the ephemeral go-git diff repository.
	// Only diffs (no plaintext token bodies) are written here.
	GitTempDir string

	// QuotaBytes is the per-cluster size limit enforced by the VFS. It is
	// derived from QuotaMB, which is what --quota-mb sets.
	QuotaBytes int64

	// QuotaMB is the --quota-mb flag value, in megabytes.
	QuotaMB int64

	// RecordRuntimeState controls whether runtime.json is updated.
	RecordRuntimeState bool

	// Transport selects the control-plane transport: "webrtc" (legacy P2P) or
	// "ws" (WebSocket session hub / Durable Object).
	Transport string

	// GraceSeconds is how long the VFS stays mounted after the vault peer goes
	// offline before auto-locking (ws transport). 0 = lock immediately.
	GraceSeconds int

	// ResumeKeyFile persists the daemon's X25519 private key at this path so a
	// restarted daemon can rejoin the same session (the hub pins daemon_pub for
	// the session's lifetime). Empty (the default) keeps the key in memory only,
	// so every start is a new identity. A resumed daemon comes back locked.
	ResumeKeyFile string

	// JoinKey, when set, joins an app-provisioned session (reverse flow) as the
	// daemon instead of creating a new session. Implies ws transport.
	JoinKey string

	// AuthorizedVaultsFile lists the vault identities this daemon accepts.
	// Absent or empty means trust-on-first-use: the first vault to complete a
	// handshake is pinned there.
	AuthorizedVaultsFile string

	// InsecureSignaling permits a plaintext (http/ws) hub on a non-loopback
	// host. The session token travels in the connect URL, so this hands the
	// session to anyone on the path; it must be asked for explicitly.
	InsecureSignaling bool

	// NoServe starts the process without any host-visible frontend: no FUSE
	// mount, no WebDAV server. The one-shot mode uses it because its only
	// reader is the child process it execs, and a socket serving every secret
	// for the length of one command is exposure with no purpose.
	NoServe bool

	// NoRuntimeState keeps the daemon from writing runtime.json. Two daemons
	// sharing a runtime directory overwrite each other's address and token, so
	// a short-lived one should stay out of that file entirely.
	NoRuntimeState bool
}

// Load parses CLI flags and merges environment variables (.env supported).
func Load(args []string) (*Config, error) {
	// Load .env silently if present; CLI/env precedence handled later.
	_ = godotenv.Load()

	fs := flag.NewFlagSet("valetd", flag.ContinueOnError)
	cfg := Bind(fs)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if err := cfg.Finish(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Bind registers the daemon's flags on fs and returns the Config they fill. A
// command that needs extra flags of its own (the one-shot mode adds the wait
// and exec ones) registers them on the same set, so every flag a person can
// pass to `serve` also works there without a second copy to fall out of date.
func Bind(fs *flag.FlagSet) *Config {
	cfg := &Config{}
	fs.BoolVar(&cfg.Dev, "dev", false, "Run in development mode (no WebRTC, local HTTP control API)")
	fs.StringVar(&cfg.MountPoint, "mount", defaultEnv("VALETFS_MOUNT", defaultMount()), "VFS mount point")
	fs.StringVar(&cfg.DevAPIAddr, "dev-addr", defaultEnv("VALETFS_DEV_ADDR", "127.0.0.1:0"), "Local control API address")
	fs.StringVar(&cfg.ControlToken, "control-token", defaultEnv("VALETFS_CONTROL_TOKEN", ""), "Local control API token (optional; random if empty)")
	fs.StringVar(&cfg.RuntimeDir, "runtime-dir", defaultEnv("VALETFS_RUNTIME_DIR", defaultRuntimeDir()), "Runtime state directory")
	fs.StringVar(&cfg.WebdavAddr, "webdav-addr", defaultEnv("VALETFS_WEBDAV_ADDR", "127.0.0.1:0"), "WebDAV listen address")
	fs.BoolVar(&cfg.WebdavDisabled, "webdav-disabled", defaultEnvBool("VALETFS_WEBDAV_DISABLED", false), "Disable WebDAV server")
	fs.BoolVar(&cfg.WebdavAllowRemote, "webdav-allow-remote", defaultEnvBool("VALETFS_WEBDAV_ALLOW_REMOTE", false), "Allow binding WebDAV to a non-loopback address (exposes every secret to the network)")
	fs.StringVar(&cfg.SignalingURL, "signaling", defaultEnv("VALETFS_SIGNALING", "https://valetfs-signaling.winm2m.workers.dev"), "Cloudflare Worker signaling URL")
	fs.StringVar(&cfg.GitTempDir, "git-dir", defaultEnv("VALETFS_GIT_DIR", defaultGitDir()), "Ephemeral go-git diff directory")

	fs.StringVar(&cfg.Transport, "transport", defaultEnv("VALETFS_TRANSPORT", "ws"), "Control-plane transport: ws (default)|webrtc")
	fs.StringVar(&cfg.JoinKey, "join", defaultEnv("VALETFS_JOIN", ""), "Join an app-provisioned session with a connection key (reverse flow)")
	fs.IntVar(&cfg.GraceSeconds, "grace", defaultEnvInt("VALETFS_GRACE", 300), "Seconds to keep VFS mounted after vault goes offline (ws transport; 0 = immediate)")
	fs.StringVar(&cfg.AuthorizedVaultsFile, "authorized-vaults", defaultEnv("VALETFS_AUTHORIZED_VAULTS", defaultAuthorizedVaults()), "File listing vault identities this daemon accepts")
	fs.BoolVar(&cfg.InsecureSignaling, "insecure-signaling", defaultEnvBool("VALETFS_INSECURE_SIGNALING", false), "Allow a plaintext hub on a non-loopback host (the session token travels in the clear)")
	fs.StringVar(&cfg.ResumeKeyFile, "resume-key-file", defaultEnv("VALETFS_RESUME_KEY_FILE", ""), "Persist the daemon X25519 key here so a restart rejoins the same session (starts locked; off by default)")
	fs.BoolVar(&cfg.NoServe, "no-serve", defaultEnvBool("VALETFS_NO_SERVE", false), "Do not mount FUSE or start WebDAV (the child process is the only reader)")
	fs.BoolVar(&cfg.NoRuntimeState, "no-runtime-state", defaultEnvBool("VALETFS_NO_RUNTIME_STATE", false), "Do not write runtime.json")

	fs.Int64Var(&cfg.QuotaMB, "quota-mb", 5, "Cluster quota in megabytes")
	return cfg
}

// Finish applies the defaults and checks that depend on more than one flag.
// Split from Bind so a caller that parses extra flags still gets the same
// validation as `serve`.
func (cfg *Config) Finish() error {
	cfg.QuotaBytes = cfg.QuotaMB * 1024 * 1024
	if cfg.JoinKey != "" {
		cfg.Transport = "ws" // reverse-join is a ws-only flow
	}

	if cfg.MountPoint == "" {
		return fmt.Errorf("mount point must not be empty")
	}
	if cfg.ControlToken == "" {
		tok, err := randomToken(16)
		if err != nil {
			return fmt.Errorf("generate control token: %w", err)
		}
		cfg.ControlToken = tok
	}
	cfg.RecordRuntimeState = cfg.DevAPIAddr == "127.0.0.1:0" && !cfg.NoRuntimeState
	return nil
}

func defaultEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func defaultEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func defaultEnvBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "TRUE" || v == "yes" || v == "YES"
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func defaultMount() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".valetfs", "mnt")
	}
	return "/tmp/valetfs-mnt"
}

func defaultGitDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".valetfs", "git")
	}
	return "/tmp/valetfs-git"
}

func defaultAuthorizedVaults() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".valetfs", "authorized_vaults")
	}
	return "/tmp/valetfs-authorized_vaults"
}

func defaultRuntimeDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".valetfs", "run")
	}
	return "/tmp/valetfs-run"
}
