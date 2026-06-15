package main

import (
	"errors"
	"net"
	"strings"

	"golang.org/x/sys/windows"
)

func isErrConnReset(err error) bool {
	if ne, ok := err.(*net.OpError); ok {
		if errno, enok := ne.Err.(windows.Errno); enok {
			return errno == 64 || errno == 10054
		}
	}
	return false
}

func isDNSError(err error) bool {
	errMsg := err.Error()
	return strings.Contains(errMsg, "No such host") ||
		strings.Contains(errMsg, "GetAddrInfoW") ||
		strings.Contains(errMsg, "dial tcp")
}

func isErrOpWrite(err error) bool {
	var ne *net.OpError
	if !errors.As(err, &ne) {
		return false
	}
	return ne.Op == "WSASend"
}

func isErrOpRead(err error) bool {
	var ne *net.OpError
	if !errors.As(err, &ne) {
		return false
	}
	return ne.Op == "WSARecv"
}

func isErrTooManyOpenFd(err error) bool {
	// TODO implement this.
	return false
}
