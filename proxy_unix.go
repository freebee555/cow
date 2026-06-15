//go:build darwin || freebsd || linux || netbsd || openbsd
// +build darwin freebsd linux netbsd openbsd

package main

import (
	"errors"
	"net"
	"strings"

	"golang.org/x/sys/unix"
)

func isErrConnReset(err error) bool {
	var ne *net.OpError
	if errors.As(err, &ne) {
		return strings.Contains(ne.Err.Error(), unix.ECONNRESET.Error())
	}
	return false
}

func isDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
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
	var ne *net.OpError
	if errors.As(err, &ne) && (ne.Err == unix.EMFILE || ne.Err == unix.ENFILE) {
		errl.Println("too many open fd")
		return true
	}
	return false
}
