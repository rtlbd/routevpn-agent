package awg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"syscall"
)

// Limits of what is read from an engine (G2).
const (
	maxLine     = 4 << 10  // longest line accepted
	maxGetBytes = 64 << 20 // largest get reply accepted
	readBuf     = 64 << 10
)

var (
	errLineTooLong = errors.New("line too long")
	errTooLarge    = errors.New("reply too large")
)

// lineReader reads lines into its own buffer, which wipe clears, so that a
// reply holding a private key leaves no copy behind (G2).
type lineReader struct {
	r          io.Reader
	buf        []byte
	start, end int
	total      int64
	limit      int64
	n          int // lines returned
}

func newLineReader(r io.Reader, limit int64) *lineReader {
	return &lineReader{r: r, buf: make([]byte, readBuf), limit: limit}
}

// next returns the next line without its '\n'. The slice is valid until
// the next call. A stream ending without '\n' is io.ErrUnexpectedEOF.
func (l *lineReader) next() ([]byte, error) {
	for {
		if i := bytes.IndexByte(l.buf[l.start:l.end], '\n'); i >= 0 {
			line := l.buf[l.start : l.start+i]
			l.start += i + 1
			l.n++
			if len(line) > maxLine {
				return nil, errLineTooLong
			}
			return line, nil
		}
		if l.end-l.start > maxLine {
			return nil, errLineTooLong
		}
		if l.start > 0 {
			n := copy(l.buf, l.buf[l.start:l.end])
			clear(l.buf[n:l.end])
			l.end = n
			l.start = 0
		}
		n, err := l.r.Read(l.buf[l.end:])
		l.end += n
		l.total += int64(n)
		if l.total > l.limit {
			return nil, errTooLarge
		}
		if err != nil {
			if n > 0 {
				continue
			}
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

func (l *lineReader) wipe() { clear(l.buf) }

// opError is a failed set. dial is true when nothing was sent (the engine
// could not be reached); otherwise the outcome is uncertain: the engine may
// have applied any prefix of the payload (device/uapi.go:249-291).
type opError struct {
	dial  bool
	errno int64 // the engine's errno (negative), 0 when there was none
	err   error
}

func (e *opError) Error() string {
	if e.errno != 0 {
		return fmt.Sprintf("the engine answered errno=%d", e.errno)
	}
	return e.err.Error()
}

func (e *opError) Unwrap() error { return e.err }

// Engine errnos (ipc/uapi_unix.go:19-25).
var (
	errnoInvalid   = -int64(syscall.EINVAL)
	errnoPortInUse = -int64(syscall.EADDRINUSE)
)

// get reads an engine's state with one get operation.
func (e *Engine) get(ctx context.Context, ec *EngineConfig, opt parseOpts) (*devState, instance, error) {
	u, err := e.open(ctx, ec)
	if err != nil {
		return nil, instance{}, err
	}
	defer u.close()
	if _, err := io.WriteString(u.c, "get=1\n\n"); err != nil {
		return nil, instance{}, unavailable("engine %q: sending get: %v", ec.ID, err)
	}
	lr := newLineReader(u.c, maxGetBytes)
	defer lr.wipe()
	st, err := parseGet(lr, opt)
	if err != nil {
		return nil, instance{}, fmt.Errorf("engine %q: %w", ec.ID, err)
	}
	return st, u.inst, nil
}

// set sends one set operation: payload is its lines, without "set=1" and
// the closing blank line. It returns the engine instance. The message buffer
// is wiped after writing, as payload must be by the caller (U9).
func (e *Engine) set(ctx context.Context, ec *EngineConfig, payload []byte) (instance, error) {
	u, err := e.open(ctx, ec)
	if err != nil {
		return instance{}, &opError{dial: true, err: err}
	}
	defer u.close()
	msg := make([]byte, 0, len(payload)+8)
	msg = append(msg, "set=1\n"...)
	msg = append(msg, payload...)
	msg = append(msg, '\n')
	_, err = u.c.Write(msg)
	clear(msg)
	if err != nil {
		return u.inst, &opError{err: unavailable("engine %q: sending set: %v", ec.ID, err)}
	}
	lr := newLineReader(u.c, maxLine)
	defer lr.wipe()
	errno, err := readErrno(lr)
	if err != nil {
		return u.inst, &opError{err: unavailable("engine %q: reading the set reply: %v", ec.ID, err)}
	}
	if errno != 0 {
		return u.inst, &opError{errno: errno, err: unavailable("engine %q: the engine answered errno=%d", ec.ID, errno)}
	}
	return u.inst, nil
}

// readErrno reads a set reply: "errno=N" and a blank line.
func readErrno(lr *lineReader) (int64, error) {
	line, err := lr.next()
	if err != nil {
		return 0, err
	}
	v, ok := bytes.CutPrefix(line, []byte("errno="))
	if !ok {
		return 0, errors.New("the reply is not an errno line")
	}
	n, err := strconv.ParseInt(string(v), 10, 64)
	if err != nil {
		return 0, errors.New("the reply's errno is not a number")
	}
	if blank, err := lr.next(); err != nil || len(blank) != 0 {
		return 0, errors.New("the reply does not end with a blank line")
	}
	return n, nil
}
