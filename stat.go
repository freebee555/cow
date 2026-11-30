// Proxy statistics.

package main

import (
	"sync"
	"sync/atomic"
)

var status struct {
	cliCnt          int32          // number of client connections
	srvConnCnt      map[string]int // number of connections for each host:port
	srvConnCntMutex sync.Mutex
}

func initStat() {
	if !debug {
		return
	}
	status.srvConnCnt = make(map[string]int)
}

func incCliCnt() int32 {
	return atomic.AddInt32(&status.cliCnt, 1)
}

func decCliCnt() int32 {
	return atomic.AddInt32(&status.cliCnt, -1)
}

func getCliCnt() int32 {
	return atomic.LoadInt32(&status.cliCnt)
}

func addSrvConnCnt(srv string, delta int) int {
	status.srvConnCntMutex.Lock()
	defer status.srvConnCntMutex.Unlock()
	if status.srvConnCnt == nil {
		status.srvConnCnt = make(map[string]int)
	}
	status.srvConnCnt[srv] += delta
	cnt := status.srvConnCnt[srv]
	if cnt <= 0 {
		delete(status.srvConnCnt, srv)
		if cnt < 0 {
			return 0
		}
	}
	return cnt
}

func incSrvConnCnt(srv string) int {
	return addSrvConnCnt(srv, 1)
}

func decSrvConnCnt(srv string) int {
	return addSrvConnCnt(srv, -1)
}
