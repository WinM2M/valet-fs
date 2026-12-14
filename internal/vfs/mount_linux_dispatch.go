//go:build linux

package vfs

import (
	"log"
	"os"
	"os/exec"
	"time"
)

// fuseAvailability is the result of a self-diagnosis for whether the running
// process can mount a FUSE filesystem.
type fuseAvailability struct {
	OK     bool
	Reason string
}

// NewMounter picks the best available frontend for the current host. It
// prefers a real FUSE mount (transparent to the user's tools) but seamlessly
// falls back to an in-process WebDAV server when FUSE is unavailable, so the
// user never has to run modprobe, install drivers, or escalate privileges.
func NewMounter(m *MemFS, token string, allowRemote bool) Mounter {
	avail := checkFUSE()
	if !avail.OK {
		// Attempt one self-healing pass before giving up.
		tryEnableFUSE()
		avail = checkFUSE()
	}
	if avail.OK {
		return &fuseMounter{fs: m}
	}
	log.Printf("valetfs: FUSE unavailable (%s); falling back to loopback WebDAV", avail.Reason)
	log.Printf("valetfs: agents and `curl` can access files at http://<webdav-addr>/ " +
		"(authenticated: use the control token as the HTTP Basic password, a Bearer " +
		"header, or ?token=; read it from runtime.json)")
	return &fallbackMounter{inner: NewWebdavMounter(m, "127.0.0.1:0", token, allowRemote)}
}

// PreUnmount forcefully detaches any ghost FUSE mount left over from a
// previous run. Safe to call even when FUSE is not available.
func PreUnmount(mountpoint string) {
	if _, err := os.Stat(mountpoint); err != nil {
		return
	}
	_ = exec.Command("fusermount", "-uz", mountpoint).Run()
}

// fallbackMounter wraps a WebdavMounter and prints its bound address once
// the listener is up, so the user immediately knows where to reach the VFS.
type fallbackMounter struct {
	inner *WebdavMounter
}

func (f *fallbackMounter) Mount(mountpoint string) error {
	// Spin a poller that prints the resolved port once Serve() has bound.
	stop := make(chan struct{})
	go func() {
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-deadline.C:
				return
			case <-tick.C:
				addr := f.inner.Addr()
				if addr != "" && addr != "127.0.0.1:0" {
					log.Printf("valetfs: WebDAV fallback ready at http://%s/  (mountpoint hint: %s)", addr, mountpoint)
					return
				}
			}
		}
	}()
	err := f.inner.Mount(mountpoint)
	close(stop)
	return err
}

func (f *fallbackMounter) Unmount() error { return f.inner.Unmount() }

func (*fallbackMounter) Backend() string { return "webdav" }
