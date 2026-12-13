package vfs

// Mounter is the platform-specific frontend that exposes a MemFS to the OS.
type Mounter interface {
	// Mount blocks until the FS is unmounted. It must be safe to call exactly once.
	Mount(mountpoint string) error
	// Unmount triggers a graceful unmount and causes Mount to return.
	Unmount() error
	// Backend reports the frontend actually in use so callers (and STATUS
	// clients) can distinguish a real kernel mount from the loopback WebDAV
	// fallback: "fuse" (kernel-backed), "webdav" (loopback HTTP), or "none"
	// (unsupported platform).
	Backend() string
}

// noMounter serves nothing at all.
//
// It exists for the one-shot mode (`valetfs run`): the only reader of that
// daemon's memory is the child process it execs, so neither a kernel mount nor a
// loopback HTTP server has anything to do. Starting either one would hold a
// socket open, on a port, serving every secret, for the length of one command
// and no longer — exposure with no purpose.
type noMounter struct{}

// NopMounter returns a Mounter that never serves anything.
func NopMounter() Mounter { return &noMounter{} }

func (*noMounter) Mount(string) error { return nil }
func (*noMounter) Unmount() error     { return nil }
func (*noMounter) Backend() string    { return "none" }
