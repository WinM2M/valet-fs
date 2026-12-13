//go:build linux && !cgo

package vfs

import "errors"

// This file is the Linux frontend's shape when the binary is built without cgo.
//
// cgofuse is a cgo binding to libfuse, so a CGO_ENABLED=0 build cannot carry a
// kernel mount. That used to mean the whole package failed to compile — a Go
// toolchain with no C compiler (a scratch container, a distroless build stage)
// could not produce valetfs at all. It compiles now, and NewMounter reports FUSE
// as unavailable, which lands on the WebDAV fallback the same way a host without
// /dev/fuse does. Release builds still enable cgo and keep the real mount.

// fuseMounter keeps the struct's field so the dispatcher's construction site is
// identical whether or not cgo is on.
type fuseMounter struct{ fs *MemFS }

func (*fuseMounter) Mount(string) error {
	return errors.New("valetfs: this binary was built without cgo, so no FUSE frontend is included")
}
func (*fuseMounter) Unmount() error  { return nil }
func (*fuseMounter) Backend() string { return "none" }

// checkFUSE reports FUSE as unavailable rather than guessing: there is no
// frontend in this binary to use even if /dev/fuse is present.
func checkFUSE() fuseAvailability {
	return fuseAvailability{Reason: "built without cgo (no FUSE frontend in this binary)"}
}

// tryEnableFUSE would have nothing to enable.
func tryEnableFUSE() {}
