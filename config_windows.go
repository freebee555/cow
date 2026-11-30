package main

import (
	"os"
	"path/filepath"
)

const (
	rcFname      = "rc.txt"
	blockedFname = "blocked.txt"
	directFname  = "direct.txt"
	statFname    = "stat.txt"

	newLine = "\r\n"
)

func getDefaultRcFile() string {
	// On windows, put the configuration file in the same directory as the cow executable.
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), rcFname)
	}
	return filepath.Join(filepath.Dir(os.Args[0]), rcFname)
}
