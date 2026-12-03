//go:build !linux

package main

import "sync"

func (tp *tproxyProxy) servePlatform(wg *sync.WaitGroup, quit <-chan struct{}) {
	defer wg.Done()
	errl.Printf("listen tproxy://%s is only supported on Linux\n", tp.addr)
}
