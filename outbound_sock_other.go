//go:build !linux

package main

import "syscall"

func outboundSockControl(network, address string, c syscall.RawConn) error {
	return nil
}
