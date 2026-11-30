//go:build darwin || freebsd || linux || netbsd || openbsd
// +build darwin freebsd linux netbsd openbsd

package main

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func isErrConnReset(err error) bool {
	return errors.Is(err, unix.ECONNRESET) || errors.Is(err, syscall.ECONNRESET)
}

func isErrOpWrite(err error) bool {
	var ne *net.OpError
	if !errors.As(err, &ne) {
		return false
	}
	return ne.Op == "write"
}

func isErrOpRead(err error) bool {
	var ne *net.OpError
	if !errors.As(err, &ne) {
		return false
	}
	return ne.Op == "read"
}

func isErrTooManyOpenFd(err error) bool {
	if errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) ||
		errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		errl.Println("too many open fd")
		return true
	}
	return false
}
