package awg

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path/filepath"
	"syscall"
	"time"
)

// Socket ownership and modes (U1, U2, U4). The directory is created by
// tmpfiles as routevpn-awg:routevpn-uapi 2750 (setgid). The engine's
// launcher binds the socket itself, as the engine user, with mode 0660
// (its group, routevpn-uapi, inherited from the directory), and execs
// amneziawg-go with WG_UAPI_FD (main.go:157-171), so the PID and
// SO_PEERCRED are the engine's. Nothing changes the socket afterwards: the
// engine exits on any inotify IN_ATTRIB or deletion event on it
// (ipc/uapi_linux.go:79-110), so the Agent only ever lstats it.
const (
	dirMode  = 0o2750
	sockMode = 0o660
)

// checkDir checks the socket directory: a real directory (not a symlink),
// owned by the engine user and the UAPI group, mode exactly 2750.
func checkDir(st statInfo, uid, gid uint32) error {
	switch {
	case st.mode&sIFMT != sIFDIR:
		return precondition("the socket directory is not a directory")
	case st.uid != uid || st.gid != gid:
		return precondition("the socket directory is owned by %d:%d, not the engine user and UAPI group %d:%d", st.uid, st.gid, uid, gid)
	case st.mode&permAll != dirMode:
		return precondition("the socket directory has mode %04o, not %04o", st.mode&permAll, dirMode)
	}
	return nil
}

// checkSock checks an engine's socket: a socket owned by the engine user and
// the UAPI group with mode exactly 0660. Anything else is refused.
func checkSock(st statInfo, uid, gid uint32) error {
	switch {
	case st.mode&sIFMT != sIFSOCK:
		return precondition("the UAPI socket is not a socket")
	case st.uid != uid || st.gid != gid:
		return precondition("the UAPI socket is owned by %d:%d, not the engine user and UAPI group %d:%d", st.uid, st.gid, uid, gid)
	case st.mode&permAll != sockMode:
		return precondition("the UAPI socket has mode %04o, not %04o", st.mode&permAll, sockMode)
	}
	return nil
}

// checkCred checks the process behind a connected socket: it must run as
// the engine user, which is never root (U1).
func checkCred(uid, engineUID uint32) error {
	if uid == 0 || uid != engineUID {
		return precondition("the process behind the UAPI socket runs as uid %d, not the engine user %d", uid, engineUID)
	}
	return nil
}

// uconn is one verified connection to an engine. One operation is sent per
// connection, and it is closed afterwards (U8).
// instance identifies one engine process: its PID (SO_PEERCRED) and its
// UAPI socket's inode and bind time. The launcher binds a new socket at
// every start (deploy/routevpn-awg-helper.sh exec), so a restart changes
// the socket even when the PID does not tell: the PID reads 0 when the
// Agent runs in another PID namespace (a container), and PIDs are reused.
type instance struct {
	pid   int32
	ino   uint64
	bound int64
}

func (i instance) String() string { return fmt.Sprintf("%d-%d-%d", i.pid, i.ino, i.bound) }

type uconn struct {
	c    net.Conn
	inst instance
	// stop releases the context watch.
	stop func() bool
}

func (u *uconn) close() {
	u.stop()
	_ = u.c.Close() // a UAPI connection carries one operation; nothing is pending on close
}

func (e *Engine) sockPath(ec *EngineConfig) string {
	return filepath.Join(e.o.SocketDir, ec.Interface+".sock")
}

// open checks the socket directory and the socket, connects, and checks
// the peer's credentials before anything is sent. The connection's
// deadline is the operation timeout or ctx's deadline, whichever is first,
// and ctx's cancellation interrupts it.
func (e *Engine) open(ctx context.Context, ec *EngineConfig) (*uconn, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable("engine %q: %v", ec.ID, err)
	}
	st, err := e.sys.lstat(e.o.SocketDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, down("engine %q: no socket directory %s", ec.ID, e.o.SocketDir)
	case err != nil:
		return nil, unavailable("engine %q: socket directory: %v", ec.ID, err)
	}
	if err := checkDir(st, e.o.EngineUID, e.o.UAPIGID); err != nil {
		return nil, err
	}
	path := e.sockPath(ec)
	st, err = e.sys.lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, down("engine %q: no UAPI socket for %s", ec.ID, ec.Interface)
	case err != nil:
		return nil, unavailable("engine %q: UAPI socket: %v", ec.ID, err)
	}
	if err := checkSock(st, e.o.EngineUID, e.o.UAPIGID); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(e.o.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	dctx, cancel := context.WithDeadline(ctx, deadline)
	c, err := e.sys.dial(dctx, path)
	cancel()
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ENOENT), errors.Is(err, fs.ErrNotExist):
		return nil, down("engine %q: nothing listens on the UAPI socket", ec.ID)
	case err != nil:
		return nil, unavailable("engine %q: connecting to the UAPI socket: %v", ec.ID, err)
	}
	pid, uid, err := e.sys.peerCred(c)
	if err != nil {
		_ = c.Close() // nothing was sent
		return nil, unavailable("engine %q: reading the socket's peer credentials: %v", ec.ID, err)
	}
	if err := checkCred(uid, e.o.EngineUID); err != nil {
		_ = c.Close() // nothing was sent
		return nil, err
	}
	if err := c.SetDeadline(deadline); err != nil {
		_ = c.Close() // nothing was sent
		return nil, unavailable("engine %q: %v", ec.ID, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	return &uconn{c: c, inst: instance{pid: pid, ino: st.ino, bound: st.mtime}, stop: stop}, nil
}
