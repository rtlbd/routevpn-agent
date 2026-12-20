//go:build linux

package awg

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"syscall"
)

// linuxSys is the real operating system. Standard library only: SO_PEERCRED
// is read with syscall.GetsockoptUcred through the connection's raw file
// descriptor (U1, U4).
type linuxSys struct{}

func newSys() sysOps { return linuxSys{} }

func (linuxSys) lstat(path string) (statInfo, error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return statInfo{}, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
		}
		return statInfo{}, &fs.PathError{Op: "lstat", Path: path, Err: err}
	}
	return statInfo{mode: st.Mode, uid: st.Uid, gid: st.Gid, ino: st.Ino, mtime: st.Mtim.Nano()}, nil
}

func (linuxSys) dial(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

func (linuxSys) peerCred(c net.Conn) (int32, uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, 0, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if credErr != nil {
		return 0, 0, fmt.Errorf("SO_PEERCRED: %w", os.NewSyscallError("getsockopt", credErr))
	}
	return cred.Pid, cred.Uid, nil
}
