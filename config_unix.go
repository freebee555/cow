//go:build darwin || freebsd || linux || netbsd || openbsd
// +build darwin freebsd linux netbsd openbsd

package main

import (
	"path/filepath"
)

const (
	rcFname      = "rc"
	blockedFname = "blocked"
	directFname  = "direct"
	statFname    = "stat"

	newLine = "\n"
)

func getDefaultRcFile() string {
	return filepath.Join(getUserHomeDir(), ".cow", rcFname)
}
