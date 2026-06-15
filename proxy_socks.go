package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// SOCKS5 listen mode
type socksProxy struct {
	addr string
}

func newSocksProxy(addr string) *socksProxy {
	return &socksProxy{addr}
}

func (sp *socksProxy) Addr() string {
	return sp.addr
}

func (sp *socksProxy) genConfig() string {
	return fmt.Sprintf("listen = socks5://%s", sp.addr)
}

func (sp *socksProxy) Serve(wg *sync.WaitGroup, quit <-chan struct{}) {
	defer wg.Done()
	ln, err := net.Listen("tcp", sp.addr)
	if err != nil {
		fmt.Println("listen socks5 failed:", err)
		return
	}
	var exit bool
	go func() {
		<-quit
		exit = true
		ln.Close()
	}()
	info.Printf("COW %s listen socks5 %s\n", version, sp.addr)

	for {
		conn, err := ln.Accept()
		if err != nil && !exit {
			errl.Printf("socks5 proxy(%s) accept %v\n", ln.Addr(), err)
			if isErrTooManyOpenFd(err) {
				connPool.CloseAll()
			}
			time.Sleep(time.Millisecond)
			continue
		}
		if exit {
			debug.Println("exiting the socks5 listener")
			break
		}
		if debug {
			debug.Printf("socks5(%s) client connected\n", conn.RemoteAddr())
		}
		go handleSocksConnection(conn)
	}
}

// handleSocksConnection performs SOCKS5 server-side handshake (RFC 1928),
// routes the target through COW's decision engine, and relays data bidirectionally.
func handleSocksConnection(clientConn net.Conn) {
	defer clientConn.Close()

	header := make([]byte, 2)
	if _, err := io.ReadFull(clientConn, header); err != nil {
		return
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(clientConn, methods); err != nil {
		return
	}
	if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(clientConn, req); err != nil {
		return
	}
	if req[1] != 0x01 {
		sendSocksReply(clientConn, 0x07)
		return
	}

	hostPort, ok := readSocksHostPort(clientConn, req[3])
	if !ok {
		sendSocksReply(clientConn, 0x08)
		return
	}

	if debug {
		debug.Printf("socks5 connect request to %s\n", hostPort)
	}

	var url URL
	url.ParseHostPort(hostPort)
	siteInfo := siteStat.GetVisitCnt(&url)

	srvconn, err := routeConnect(&url, siteInfo)
	if err != nil {
		sendSocksReply(clientConn, socksErrToReply(err))
		return
	}
	defer srvconn.Close()

	sv := newServerConn(srvconn, url.HostPort, siteInfo)
	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relaySocks(clientConn, sv)
}

func readSocksHostPort(conn net.Conn, atyp byte) (string, bool) {
	switch atyp {
	case 0x01:
		addr := make([]byte, 4+2)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", false
		}
		ip := net.IP(addr[0:4])
		port := binary.BigEndian.Uint16(addr[4:6])
		return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), true
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", false
		}
		domainLen := int(lenBuf[0])
		domainAndPort := make([]byte, domainLen+2)
		if _, err := io.ReadFull(conn, domainAndPort); err != nil {
			return "", false
		}
		host := string(domainAndPort[0:domainLen])
		port := binary.BigEndian.Uint16(domainAndPort[domainLen:])
		return net.JoinHostPort(host, fmt.Sprintf("%d", port)), true
	case 0x04:
		addr := make([]byte, 16+2)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", false
		}
		ip := net.IP(addr[0:16])
		port := binary.BigEndian.Uint16(addr[16:18])
		return net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)), true
	default:
		return "", false
	}
}

func relaySocks(clientConn net.Conn, sv *serverConn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(sv, clientConn)
	}()
	go func() {
		defer wg.Done()
		io.Copy(&visitWriter{Writer: clientConn, sv: sv}, sv)
	}()
	wg.Wait()
}

type visitWriter struct {
	io.Writer
	sv    *serverConn
	total int
}

func (w *visitWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.total += n
	if w.total > relayVisitThreshold {
		w.sv.updateVisit()
	}
	return n, err
}

func socksErrToReply(err error) byte {
	if err == nil {
		return 0x00
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return 0x03
	}
	return 0x01
}

func sendSocksReply(conn net.Conn, rep byte) {
	conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}
