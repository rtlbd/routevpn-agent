package awg

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// U2/U4: socket directory and socket modes and owners.
func TestSocketChecks(t *testing.T) {
	dir := func(mode, uid, gid uint32) statInfo { return statInfo{mode: mode, uid: uid, gid: gid} }
	for _, c := range []struct {
		name string
		st   statInfo
		ok   bool
	}{
		{"good", dir(sIFDIR|0o2750, testUID, testGID), true},
		{"symlink", dir(0o120000|0o2750, testUID, testGID), false},
		{"no setgid", dir(sIFDIR|0o750, testUID, testGID), false},
		{"world readable", dir(sIFDIR|0o2755, testUID, testGID), false},
		{"group writable", dir(sIFDIR|0o2770, testUID, testGID), false},
		{"owned by root", dir(sIFDIR|0o2750, 0, testGID), false},
		{"wrong group", dir(sIFDIR|0o2750, testUID, 0), false},
	} {
		err := checkDir(c.st, testUID, testGID)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, engine.ErrPrecondition)) {
			t.Errorf("dir %s: %v", c.name, err)
		}
	}
	for _, c := range []struct {
		name string
		st   statInfo
		want error // nil: accepted
		down bool
	}{
		{"good", dir(sIFSOCK|0o660, testUID, testGID), nil, false},
		{"0700", dir(sIFSOCK|0o700, testUID, testGID), engine.ErrPrecondition, false},
		{"0600", dir(sIFSOCK|0o600, testUID, testGID), engine.ErrPrecondition, false},
		{"0640", dir(sIFSOCK|0o640, testUID, testGID), engine.ErrPrecondition, false},
		{"setgid socket", dir(sIFSOCK|0o2660, testUID, testGID), engine.ErrPrecondition, false},
		{"world writable", dir(sIFSOCK|0o666, testUID, testGID), engine.ErrPrecondition, false},
		{"group only 0060", dir(sIFSOCK|0o060, testUID, testGID), engine.ErrPrecondition, false},
		{"regular file", dir(0o100000|0o660, testUID, testGID), engine.ErrPrecondition, false},
		{"other owner", dir(sIFSOCK|0o660, 1234, testGID), engine.ErrPrecondition, false},
		{"other group", dir(sIFSOCK|0o660, testUID, 1234), engine.ErrPrecondition, false},
	} {
		err := checkSock(c.st, testUID, testGID)
		switch {
		case c.want == nil && err != nil, c.want != nil && !errors.Is(err, c.want), isDown(err) != c.down:
			t.Errorf("socket %s: %v", c.name, err)
		}
	}
	if checkCred(0, 0) == nil || checkCred(1234, testUID) == nil || checkCred(testUID, testUID) != nil {
		t.Fatal("checkCred")
	}
}

// U1: a process that is not the engine user gets nothing: no operation is
// sent, and the engine is a Problem.
func TestPeerCredRefused(t *testing.T) {
	for _, uid := range []uint32{0, 1234} {
		h := newHarness(t, 1)
		h.sys.setSock(h.fake[0], func(s *fakeSock) { s.uid = uid })
		v := h.view()
		if len(v.Engines) != 0 || len(v.Problems) != 1 {
			t.Fatalf("uid %d: view %+v", uid, v)
		}
		if _, err := h.e.InstanceID(context.Background(), "e0"); !errors.Is(err, engine.ErrPrecondition) {
			t.Fatalf("uid %d: %v", uid, err)
		}
		h.fake[0].mu.Lock()
		ops := 0
		for _, n := range h.fake[0].opsPer {
			ops += n
		}
		h.fake[0].mu.Unlock()
		if ops != 0 || h.fake[0].getCount() != 0 {
			t.Fatalf("uid %d: %d operations reached the process", uid, ops)
		}
	}
}

func TestSocketMissingAndWrongMode(t *testing.T) {
	h := newHarness(t, 1)
	h.fake[0].kill()
	if _, err := h.e.InstanceID(context.Background(), "e0"); !isDown(err) || !errors.Is(err, engine.ErrUnavailable) {
		t.Fatalf("absent socket: %v", err)
	}
	h.fake[0].start()
	h.sys.setSock(h.fake[0], func(s *fakeSock) { s.st.mode = sIFSOCK | 0o700 })
	if _, err := h.e.InstanceID(context.Background(), "e0"); isDown(err) || !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("0700 socket: %v", err)
	}
	h.sys.setSock(h.fake[0], func(s *fakeSock) { s.st.mode = sIFSOCK | 0o660 })
	h.sys.mu.Lock()
	h.sys.dirGone = true
	h.sys.mu.Unlock()
	if _, err := h.e.InstanceID(context.Background(), "e0"); !isDown(err) {
		t.Fatalf("no directory: %v", err)
	}
	if _, err := h.e.InstanceID(context.Background(), "nope"); !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("unknown engine: %v", err)
	}
}

// U8: every operation has a deadline.
func TestStalledEngineTimesOut(t *testing.T) {
	h := newHarness(t, 1, func(o *Options) { o.Timeout = 300 * time.Millisecond })
	h.fake[0].mu.Lock()
	h.fake[0].stall = true
	h.fake[0].mu.Unlock()
	start := time.Now()
	v := h.view()
	if len(v.Engines) != 0 || time.Since(start) > 3*time.Second {
		t.Fatalf("view %+v after %v", v, time.Since(start))
	}
	// ctx cancellation interrupts an operation too.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	h2 := newHarness(t, 1)
	h2.fake[0].mu.Lock()
	h2.fake[0].stall = true
	h2.fake[0].mu.Unlock()
	start = time.Now()
	if _, _, err := h2.e.get(ctx, &h2.cfgs[0], parseOpts{}); !errors.Is(err, engine.ErrUnavailable) || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

// The real Linux implementation: lstat modes and SO_PEERCRED.
func TestLinuxSys(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	sys := newSys()
	dir, err := os.MkdirTemp("", "awgsys")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.Chmod(dir, 0o750|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	st, err := sys.lstat(dir)
	if err != nil || st.mode&sIFMT != sIFDIR || st.mode&permAll != 0o2750 || st.uid != uint32(os.Getuid()) {
		t.Fatalf("lstat dir: %+v %v", st, err)
	}
	if _, err := sys.lstat(filepath.Join(dir, "none")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	path := filepath.Join(dir, "rvawg0.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(200 * time.Millisecond)
			_ = c.Close()
		}
	}()
	st, err = sys.lstat(path)
	if err != nil || st.mode&sIFMT != sIFSOCK {
		t.Fatalf("lstat socket: %+v %v", st, err)
	}
	c, err := sys.dial(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	pid, uid, err := sys.peerCred(c)
	if err != nil || pid != int32(os.Getpid()) || uid != uint32(os.Getuid()) {
		t.Fatalf("peerCred: %d %d %v", pid, uid, err)
	}
	// Running as root: the real credential is refused, as it must be.
	if os.Getuid() == 0 && checkCred(uid, uid) == nil {
		t.Fatal("uid 0 accepted")
	}
	_ = ln.Close()
	if _, err := sys.dial(context.Background(), path); err == nil {
		t.Fatal("dial without a listener")
	}
}
