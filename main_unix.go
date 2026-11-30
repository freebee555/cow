//go:build darwin || freebsd || linux || netbsd || openbsd
// +build darwin freebsd linux netbsd openbsd

package main

import (
	"os"
	"os/signal"

	"golang.org/x/sys/unix"
)

func sigHandler() {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, unix.SIGINT, unix.SIGTERM, unix.SIGUSR1, unix.SIGHUP)

	for sig := range sigChan {
		if sig == unix.SIGHUP {
			info.Println("SIGHUP caught, reloading rules and resetting network state")
			reloadRules()
			resetNetworkState()
			continue
		}
		info.Printf("%v caught, exit\n", sig)
		storeSiteStat(siteStatExit)
		if sig == unix.SIGUSR1 {
			relaunch = true
		}
		close(quit)
		break
	}
}
