//go:build !linux

package awg

import (
	"context"
	"errors"
	"net"
)

// The direct engine needs Linux (SO_PEERCRED, /proc); elsewhere every
// operation fails, so the package still builds for tooling.
type otherSys struct{}

func newSys() sysOps { return otherSys{} }

var errNotLinux = errors.New("the AmneziaWG engine is supported on Linux only")

func (otherSys) lstat(string) (statInfo, error)                 { return statInfo{}, errNotLinux }
func (otherSys) dial(context.Context, string) (net.Conn, error) { return nil, errNotLinux }
func (otherSys) peerCred(net.Conn) (int32, uint32, error)       { return 0, 0, errNotLinux }
