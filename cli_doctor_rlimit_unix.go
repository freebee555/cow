//go:build !windows

package main

import "golang.org/x/sys/unix"

func getNofileLimit() (uint64, uint64, bool) {
	var rlim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rlim); err != nil {
		return 0, 0, false
	}
	return rlim.Cur, rlim.Max, true
}
