package awg

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// statInfo is what lstat says about the socket directory or a socket.
type statInfo struct {
	mode  uint32 // st_mode: file type and permission bits
	uid   uint32
	gid   uint32
	ino   uint64 // inode number
	mtime int64  // st_mtim, Unix nanoseconds: when a socket was bound
}

// File types and permission masks of st_mode (Linux, POSIX values).
const (
	sIFMT   = 0o170000
	sIFDIR  = 0o040000
	sIFSOCK = 0o140000
	permAll = 0o7777
)

// sysOps is the operating system as the client needs it. The Linux
// implementation is in sys_linux.go; tests replace it so that ownership and
// modes can be tested without root.
type sysOps interface {
	// lstat reports on path without following a final symlink; a missing
	// path is an error matching fs.ErrNotExist.
	lstat(path string) (statInfo, error)
	// dial connects to the UAPI socket at path; a socket without a
	// listener is an error matching syscall.ECONNREFUSED.
	dial(ctx context.Context, path string) (net.Conn, error)
	// peerCred is the process on the other end of c (SO_PEERCRED).
	peerCred(c net.Conn) (pid int32, uid uint32, err error)
}

// errDown marks an engine that is not running: no socket directory, no
// socket, or no listener on it. A userspace engine keeps its peers in
// memory only, so an engine that is down holds no peer
// (docs/awg.md#lifecycle).
var errDown = errors.New("the engine is not running")

func down(format string, a ...any) error {
	return fmt.Errorf("%w: %w: "+format, append([]any{engine.ErrUnavailable, errDown}, a...)...)
}

func unavailable(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{engine.ErrUnavailable}, a...)...)
}

func precondition(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{engine.ErrPrecondition}, a...)...)
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{engine.ErrInvalid}, a...)...)
}

// isDown reports whether err says the engine is not running.
func isDown(err error) bool { return errors.Is(err, errDown) }
