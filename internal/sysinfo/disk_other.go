//go:build !linux

package sysinfo

import "errors"

// diskUsage is Linux-only; the Agent runs on Linux.
func diskUsage(string) (used, total uint64, err error) {
	return 0, 0, errors.New("sysinfo: disk usage is read on Linux only")
}
