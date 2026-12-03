//go:build linux

package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func outboundSockControl(network, address string, c syscall.RawConn) error {
	mark := config.TProxyMark
	if mark <= 0 {
		return nil
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	}); err != nil {
		return err
	}
	return sockErr
}
