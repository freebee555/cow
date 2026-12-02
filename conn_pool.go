// Share server connections between different clients.

package main

import (
	"sync"
	"time"
)

// Maximum number of connections to a server.
const maxServerConnCnt = 5

// Store each server's connections in separate channels, getting
// connections for different servers can be done in parallel.
type ConnPool struct {
	idleConn map[string]chan *serverConn
	sync.RWMutex
}

var connPool = &ConnPool{
	idleConn: map[string]chan *serverConn{},
}

func getConnFromChan(ch chan *serverConn) (sv *serverConn) {
	for {
		select {
		case sv = <-ch:
			if sv.mayBeClosed() {
				sv.Close()
				continue
			}
			return sv
		default:
			return nil
		}
	}
}

func putConnToChan(sv *serverConn, ch chan *serverConn, chname string) {
	select {
	case ch <- sv:
		debug.Printf("connPool channel %s: put conn\n", chname)
		return
	default:
		debug.Printf("connPool channel %s: full", chname)
		sv.Close()
	}
}

func (cp *ConnPool) Get(hostPort string, asDirect bool) (sv *serverConn) {
	cp.RLock()
	ch := cp.idleConn[hostPort]
	cp.RUnlock()

	if ch != nil {
		sv = getConnFromChan(ch)
	}
	if sv != nil {
		debug.Printf("connPool %s: get conn\n", hostPort)
		return sv
	}
	return nil
}

func (cp *ConnPool) Put(sv *serverConn) {
	key := sv.poolKey
	if key == "" {
		key = sv.hostPort
	}
	cp.Lock()
	ch := cp.idleConn[key]
	if ch == nil {
		debug.Printf("connPool %s: new channel\n", key)
		ch = make(chan *serverConn, maxServerConnCnt)
		ch <- sv
		cp.idleConn[key] = ch
		cp.Unlock()
		go cp.closeStaleServerConn(ch, key)
		return
	}
	cp.Unlock()
	putConnToChan(sv, ch, key)
}

type chanInPool struct {
	hostPort string
	ch       chan *serverConn
}

func (cp *ConnPool) CloseAll() {
	debug.Println("connPool: close all server connections")

	var connCh []chanInPool
	cp.RLock()
	for hostPort, ch := range cp.idleConn {
		connCh = append(connCh, chanInPool{hostPort, ch})
	}
	cp.RUnlock()

	for _, hc := range connCh {
		cp.closeServerConn(hc.ch, hc.hostPort, true)
	}
}

func (cp *ConnPool) closeServerConn(ch chan *serverConn, hostPort string, force bool) (done bool) {
	lcnt := len(ch)
	if lcnt == 0 {
		lcnt = 1
	}
	for i := 0; i < lcnt; i++ {
		select {
		case sv := <-ch:
			if force || sv.mayBeClosed() {
				debug.Printf("connPool channel %s: close one conn\n", hostPort)
				sv.Close()
			} else {
				debug.Printf("connPool channel %s: put back conn\n", hostPort)
				select {
				case ch <- sv:
				default:
					sv.Close()
				}
			}
		default:
			cp.Lock()
			if cp.idleConn[hostPort] == ch && len(ch) == 0 {
				debug.Printf("connPool channel %s: remove\n", hostPort)
				delete(cp.idleConn, hostPort)
				cp.Unlock()
				return true
			}
			cp.Unlock()
			return false
		}
	}
	return false
}

func (cp *ConnPool) closeStaleServerConn(ch chan *serverConn, hostPort string) {
	for {
		time.Sleep(5 * time.Second)
		if done := cp.closeServerConn(ch, hostPort, false); done {
			break
		}
	}
	// Final wait to drain any concurrent Put that grabbed ch before removal.
	time.Sleep(2 * time.Second)
	for {
		select {
		case sv := <-ch:
			debug.Printf("connPool channel %s: close conn after removed\n", hostPort)
			sv.Close()
		default:
			debug.Printf("connPool channel %s: cleanup done\n", hostPort)
			return
		}
	}
}
