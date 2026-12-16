package sysinfo

import (
	"errors"
	"syscall"
)

// diskUsage returns the filesystem holding path as df shows it: used
// blocks, and a total of used plus the blocks unprivileged users may still
// use (space reserved for root is left out).
func diskUsage(path string) (used, total uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	if st.Bsize <= 0 || st.Bfree > st.Blocks {
		return 0, 0, errors.New("sysinfo: unexpected statfs result")
	}
	bs := uint64(st.Bsize)
	used = (st.Blocks - st.Bfree) * bs
	total = used + st.Bavail*bs
	if total == 0 {
		return 0, 0, errors.New("sysinfo: filesystem has no blocks")
	}
	return used, total, nil
}
