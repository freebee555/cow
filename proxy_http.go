package main

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
)

type httpProxy struct {
	addr      string // listen address, contains port
	port      string // for use when generating PAC
	addrInPAC string // proxy server address to use in PAC
}

func newHttpProxy(addr, addrInPAC string) *httpProxy {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		panic("proxy addr" + err.Error())
	}
	return &httpProxy{addr, port, addrInPAC}
}

func (proxy *httpProxy) genConfig() string {
	if proxy.addrInPAC != "" {
		return fmt.Sprintf("listen = http://%s %s", proxy.addr, proxy.addrInPAC)
	}
	return fmt.Sprintf("listen = http://%s", proxy.addr)
}

func (proxy *httpProxy) Addr() string {
	return proxy.addr
}

func (hp *httpProxy) pacURL() string {
	host, _, _ := net.SplitHostPort(hp.addr)
	if host == "" || host == "0.0.0.0" {
		return fmt.Sprintf("http://<hostip>:%s/pac", hp.port)
	}
	if hp.addrInPAC == "" {
		return fmt.Sprintf("http://%s/pac", hp.addr)
	}
	return fmt.Sprintf("http://%s/pac", hp.addrInPAC)
}

func (hp *httpProxy) Serve(wg *sync.WaitGroup, quit <-chan struct{}) {
	defer wg.Done()
	ln, err := net.Listen("tcp", hp.addr)
	if err != nil {
		fmt.Println("listen http failed:", err)
		return
	}
	var exit atomic.Bool
	go func() {
		<-quit
		exit.Store(true)
		ln.Close()
	}()
	info.Printf("COW %s listen http %s, PAC url %s\n", version, hp.addr, hp.pacURL())

	var acceptBackoff acceptErrorBackoff
	for {
		conn, err := ln.Accept()
		if err != nil && !exit.Load() {
			acceptBackoff.onError("http", ln.Addr().String(), err)
			continue
		}
		acceptBackoff.reset()
		if exit.Load() {
			debug.Println("exiting the http listener")
			break
		}
		if !prepareAcceptedClientConn(conn, "http") {
			continue
		}
		c := newClientConn(conn, hp)
		go c.serve()
	}
}
