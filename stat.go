// Proxy statistics.

package main

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type acceptErrorBackoff struct {
	backoff    time.Duration
	lastLog    time.Time
	suppressed int
}

func (b *acceptErrorBackoff) reset() {
	b.backoff = 0
	b.suppressed = 0
}

func (b *acceptErrorBackoff) onError(listener, addr string, err error) {
	const (
		minAcceptBackoff  = 5 * time.Millisecond
		maxAcceptBackoff  = time.Second
		acceptLogInterval = 5 * time.Second
	)
	runtimeHealth.IncTCPAcceptErr()
	faultStore.Record("accept", addr, listener, err.Error())
	if isErrTooManyOpenFd(err) {
		connPool.CloseAll()
	}
	if b.backoff <= 0 {
		b.backoff = minAcceptBackoff
	} else {
		b.backoff *= 2
		if b.backoff > maxAcceptBackoff {
			b.backoff = maxAcceptBackoff
		}
	}
	now := time.Now()
	if b.lastLog.IsZero() || now.Sub(b.lastLog) >= acceptLogInterval {
		if b.suppressed > 0 {
			errl.Printf("%s proxy(%s) accept %v (suppressed %d repeated errors)\n", listener, addr, err, b.suppressed)
			b.suppressed = 0
		} else {
			errl.Printf("%s proxy(%s) accept %v\n", listener, addr, err)
		}
		b.lastLog = now
	} else {
		b.suppressed++
	}
	time.Sleep(b.backoff)
}

var maxActiveTCPClients int32 = 4096

func canAcceptTCPClient() bool {
	limit := atomic.LoadInt32(&maxActiveTCPClients)
	return limit <= 0 || getCliCnt() < limit
}

func prepareAcceptedClientConn(conn net.Conn, listener string) bool {
	if !canAcceptTCPClient() {
		runtimeHealth.IncTCPReject()
		faultStore.Record("accept", listener, "", fmt.Sprintf("active clients reached limit (%d)", atomic.LoadInt32(&maxActiveTCPClients)))
		errl.Printf("%s proxy rejected connection from %s: active clients reached limit (%d)\n",
			listener, conn.RemoteAddr(), atomic.LoadInt32(&maxActiveTCPClients))
		conn.Close()
		return false
	}
	enableTCPKeepAlive(conn)
	return true
}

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
