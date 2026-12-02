package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// prefixConn prepends already-sniffed bytes before delegating Reads to Conn.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("CloseWrite not supported")
}

// mixedProxy serves both HTTP proxy (including /pac) and SOCKS5 on one port
// by peeking the first byte of each accepted connection.
type mixedProxy struct {
	hp *httpProxy
}

func newMixedProxy(addr, addrInPAC string) *mixedProxy {
	return &mixedProxy{hp: newHttpProxy(addr, addrInPAC)}
}

func (mp *mixedProxy) Addr() string {
	return mp.hp.addr
}

func (mp *mixedProxy) genConfig() string {
	if mp.hp.addrInPAC != "" {
		return fmt.Sprintf("listen = mixed://%s %s", mp.hp.addr, mp.hp.addrInPAC)
	}
	return fmt.Sprintf("listen = mixed://%s", mp.hp.addr)
}

func (mp *mixedProxy) Serve(wg *sync.WaitGroup, quit <-chan struct{}) {
	defer wg.Done()
	ln, err := net.Listen("tcp", mp.hp.addr)
	if err != nil {
		fmt.Println("listen mixed failed:", err)
		return
	}
	var exit atomic.Bool
	go func() {
		<-quit
		exit.Store(true)
		ln.Close()
	}()
	info.Printf("COW %s listen mixed (http+socks5) %s, PAC url %s\n",
		version, mp.hp.addr, mp.hp.pacURL())

	var acceptBackoff acceptErrorBackoff
	for {
		conn, err := ln.Accept()
		if err != nil && !exit.Load() {
			acceptBackoff.onError("mixed", ln.Addr().String(), err)
			continue
		}
		acceptBackoff.reset()
		if exit.Load() {
			debug.Println("exiting the mixed listener")
			break
		}
		if !prepareAcceptedClientConn(conn, "mixed") {
			continue
		}
		go handleMixedConnection(conn, mp.hp)
	}
}

func handleMixedConnection(conn net.Conn, hp *httpProxy) {
	defer recoverGoroutine("mixed handleMixedConnection")
	conn.SetReadDeadline(time.Now().Add(clientConnTimeout))
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(zeroTime)

	pconn := &prefixConn{Conn: conn, prefix: first[:]}
	if first[0] == 0x05 {
		handleSocksConnection(pconn)
		return
	}
	c := newClientConn(pconn, hp)
	c.serve()
}
