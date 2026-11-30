package main

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

func isErrConnReset(err error) bool {
	if errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.ERROR_NETNAME_DELETED) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == 64 || errno == 10054
	}
	return false
}

func isErrOpWrite(err error) bool {
	var ne *net.OpError
	if !errors.As(err, &ne) {
		return false
	}
	return ne.Op == "write" || ne.Op == "WSASend"
}

func isErrOpRead(err error) bool {
	var ne *net.OpError
	if !errors.As(err, &ne) {
		return false
	}
	return ne.Op == "read" || ne.Op == "WSARecv"
}

func isErrTooManyOpenFd(err error) bool {
	return false
}
