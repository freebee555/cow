package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func setupHTTPProxyRetryEnv(t *testing.T, dialer func(*URL, *VisitCnt) (net.Conn, error)) func() {
	t.Helper()
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origAuth := auth
	origDialer := directDialer

	initConfig("")
	config.RaceDelay = 0
	siteStat = newSiteStat()
	siteStat.load("")
	auth.required = false
	parentProxy = &backupParentPool{}
	directDialer = dialer

	return func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		auth = origAuth
		directDialer = origDialer
	}
}

func TestHTTPPostNotRetriedOnServerEOF(t *testing.T) {
	var executions atomic.Int32
	cleanup := setupHTTPProxyRetryEnv(t, func(u *URL, si *VisitCnt) (net.Conn, error) {
		srv, cli := net.Pipe()
		go func() {
			defer srv.Close()
			br := bufio.NewReader(srv)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_, _ = io.ReadAll(req.Body)
			_ = req.Body.Close()
			executions.Add(1)
			// Server executed POST and immediately closes connection without sending a response.
		}()
		return directConn{cli}, nil
	})
	defer cleanup()

	cliApp, cliProxySide := net.Pipe()
	defer cliApp.Close()

	cc := newClientConn(cliProxySide, newHttpProxy("127.0.0.1:7777", ""))
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		cc.serve()
	}()

	cliApp.SetDeadline(time.Now().Add(3 * time.Second))
	rawReq := "POST http://orders.example.com/pay HTTP/1.1\r\n" +
		"Host: orders.example.com\r\n" +
		"Content-Length: 10\r\n\r\n" +
		"amount=100"
	if _, err := io.WriteString(cliApp, rawReq); err != nil {
		t.Fatalf("write POST request: %v", err)
	}

	respBytes, err := io.ReadAll(cliApp)
	if err != nil {
		t.Fatalf("read proxy response: %v", err)
	}
	<-serveDone

	if got := executions.Load(); got != 1 {
		t.Fatalf("POST executed %d times, want strictly 1", got)
	}
	if !strings.HasPrefix(string(respBytes), "HTTP/1.1 502 ") {
		t.Fatalf("expected HTTP 502 error response, got:\n%s", string(respBytes))
	}
}

func TestHTTPPatchNotRetriedOnBlockedReset(t *testing.T) {
	var directExecutions atomic.Int32
	var parentCalls atomic.Int32

	cleanup := setupHTTPProxyRetryEnv(t, func(u *URL, si *VisitCnt) (net.Conn, error) {
		srv, cli := net.Pipe()
		go func() {
			defer srv.Close()
			br := bufio.NewReader(srv)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_, _ = io.ReadAll(req.Body)
			_ = req.Body.Close()
			directExecutions.Add(1)
		}()
		return directConn{&resetDirectConn{cli}}, nil
	})
	defer cleanup()

	parentProxy = &mockParentPoolForRetry{
		dial: func(u *URL) (net.Conn, error) {
			parentCalls.Add(1)
			srv, cli := net.Pipe()
			go srv.Close()
			return socksConn{Conn: cli, parent: newSocksParent("mock:1080")}, nil
		},
	}

	cliApp, cliProxySide := net.Pipe()
	defer cliApp.Close()

	cc := newClientConn(cliProxySide, newHttpProxy("127.0.0.1:7777", ""))
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		cc.serve()
	}()

	cliApp.SetDeadline(time.Now().Add(3 * time.Second))
	rawReq := "PATCH http://api.example.com/item/1 HTTP/1.1\r\n" +
		"Host: api.example.com\r\n" +
		"Content-Length: 9\r\n\r\n" +
		`{"op":1}` + "\n"
	if _, err := io.WriteString(cliApp, rawReq); err != nil {
		t.Fatalf("write PATCH request: %v", err)
	}

	respBytes, err := io.ReadAll(cliApp)
	if err != nil {
		t.Fatalf("read proxy response: %v", err)
	}
	<-serveDone

	if got := directExecutions.Load(); got != 1 {
		t.Fatalf("PATCH executed %d times on direct server, want 1", got)
	}
	if got := parentCalls.Load(); got != 0 {
		t.Fatalf("expected 0 parent proxy retries for PATCH, got %d", got)
	}
	if !strings.HasPrefix(string(respBytes), "HTTP/1.1 502 ") {
		t.Fatalf("expected 502 error response, got:\n%s", string(respBytes))
	}

	u, _ := ParseRequestURI("http://api.example.com/item/1")
	if !siteStat.GetVisitCnt(u).AsTempBlocked() {
		t.Fatal("expected blocked reset on PATCH to still mark site TempBlocked for future requests")
	}
}

func TestHTTPGetStillRetriedOnServerEOF(t *testing.T) {
	var attempts atomic.Int32
	cleanup := setupHTTPProxyRetryEnv(t, func(u *URL, si *VisitCnt) (net.Conn, error) {
		attempt := attempts.Add(1)
		srv, cli := net.Pipe()
		go func() {
			defer srv.Close()
			br := bufio.NewReader(srv)
			_, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			if attempt == 1 {
				// Simulate truncated/closed idle connection EOF -> should retry for idempotent GET
				return
			}
			_, _ = io.WriteString(srv, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		}()
		return directConn{cli}, nil
	})
	defer cleanup()

	cliApp, cliProxySide := net.Pipe()
	defer cliApp.Close()

	cc := newClientConn(cliProxySide, newHttpProxy("127.0.0.1:7777", ""))
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		cc.serve()
	}()

	cliApp.SetDeadline(time.Now().Add(3 * time.Second))
	rawReq := "GET http://static.example.com/index.html HTTP/1.1\r\n" +
		"Host: static.example.com\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(cliApp, rawReq); err != nil {
		t.Fatalf("write GET request: %v", err)
	}

	respBytes, err := io.ReadAll(cliApp)
	if err != nil {
		t.Fatalf("read GET response: %v", err)
	}
	<-serveDone

	if got := attempts.Load(); got != 2 {
		t.Fatalf("GET attempts = %d, want 2", got)
	}
	if !strings.Contains(string(respBytes), "HTTP/1.1 200 OK") || !strings.HasSuffix(string(respBytes), "ok") {
		t.Fatalf("unexpected GET response:\n%s", string(respBytes))
	}
}

func TestHTTPNonIdempotentSkipsConnPool(t *testing.T) {
	var dialCount atomic.Int32
	cleanup := setupHTTPProxyRetryEnv(t, func(u *URL, si *VisitCnt) (net.Conn, error) {
		dialCount.Add(1)
		_, cli := net.Pipe()
		return directConn{cli}, nil
	})
	defer cleanup()

	origPool := connPool
	connPool = &ConnPool{idleConn: map[string]chan *serverConn{}}
	defer func() {
		connPool.CloseAll()
		connPool = origPool
	}()

	u, _ := ParseRequestURI("http://pool.example.com/action")
	si := siteStat.GetVisitCnt(u)
	_, pooledCli := net.Pipe()
	pooledSV := newServerConn(directConn{pooledCli}, u.HostPort, si)
	pooledSV.willCloseOn = time.Now().Add(10 * time.Second)
	connPool.Put(pooledSV)

	_, ccConn := net.Pipe()
	defer ccConn.Close()
	cc := &clientConn{Conn: ccConn}

	// Non-idempotent POST must dial a fresh connection instead of reusing pooledSV
	postReq := Request{Method: "POST", URL: u}
	svPost, err := cc.getServerConn(&postReq)
	if err != nil {
		t.Fatalf("getServerConn POST: %v", err)
	}
	defer svPost.Close()
	if dialCount.Load() != 1 || svPost == pooledSV {
		t.Fatalf("expected POST to bypass connPool and dial fresh conn (dials=%d, same=%v)", dialCount.Load(), svPost == pooledSV)
	}

	// Idempotent GET should still reuse pooledSV from connPool
	getReq := Request{Method: "GET", URL: u}
	svGet, err := cc.getServerConn(&getReq)
	if err != nil {
		t.Fatalf("getServerConn GET: %v", err)
	}
	defer svGet.Close()
	if dialCount.Load() != 1 || svGet != pooledSV {
		t.Fatalf("expected GET to reuse pooled conn (dials=%d, same=%v)", dialCount.Load(), svGet == pooledSV)
	}
}

func TestSocksAndConnectNonTLSNotReplayed(t *testing.T) {
	t.Run("SOCKS5 TCP does not replay non-TLS plaintext application bytes", func(t *testing.T) {
		origParent := parentProxy
		origSS := siteStat
		defer func() {
			parentProxy = origParent
			siteStat = origSS
		}()

		siteStat = newSiteStat()
		var parentCalls atomic.Int32
		parentProxy = &mockParentPoolForRetry{
			dial: func(u *URL) (net.Conn, error) {
				parentCalls.Add(1)
				srv, _ := net.Pipe()
				return socksConn{Conn: srv, parent: newSocksParent("mock:1080")}, nil
			},
		}

		cliApp, cliProxySide := net.Pipe()
		defer cliApp.Close()
		directProxySide, directRemoteSide := net.Pipe()

		u, _ := ParseRequestURI("http://plain.example.com:80")
		si := siteStat.GetVisitCnt(u)
		sv := newServerConn(directConn{&resetDirectConn{directProxySide}}, u.HostPort, si)

		relayDone := make(chan struct{})
		go func() {
			defer close(relayDone)
			relaySocksWithRetry(cliProxySide, u, si, sv)
			cliProxySide.Close()
		}()

		directGot := make(chan string, 1)
		go func() {
			buf := make([]byte, 256)
			n, _ := directRemoteSide.Read(buf)
			directGot <- string(buf[:n])
			directRemoteSide.Close()
		}()

		cliApp.SetDeadline(time.Now().Add(3 * time.Second))
		payload := "POST /transfer HTTP/1.1\r\nHost: plain.example.com\r\nContent-Length: 4\r\n\r\n1000"
		if _, err := io.WriteString(cliApp, payload); err != nil {
			t.Fatalf("write plaintext POST: %v", err)
		}

		if got := <-directGot; got != payload {
			t.Fatalf("direct server got %q, want %q", got, payload)
		}
		_, _ = io.ReadAll(cliApp)
		<-relayDone

		if got := parentCalls.Load(); got != 0 {
			t.Fatalf("expected 0 parent replay attempts for non-TLS SOCKS5 payload, got %d", got)
		}
		if !si.AsTempBlocked() {
			t.Fatal("expected site to still be marked TempBlocked for subsequent connections")
		}
	})

	t.Run("SOCKS5 TCP allows pure reconnect when zero bytes sent", func(t *testing.T) {
		origParent := parentProxy
		origSS := siteStat
		defer func() {
			parentProxy = origParent
			siteStat = origSS
		}()

		siteStat = newSiteStat()
		parentSrv, parentCli := net.Pipe()
		defer parentCli.Close()
		var parentCalls atomic.Int32
		parentProxy = &mockParentPoolForRetry{
			dial: func(u *URL) (net.Conn, error) {
				parentCalls.Add(1)
				return socksConn{Conn: parentSrv, parent: newSocksParent("mock:1080")}, nil
			},
		}

		cliApp, cliProxySide := net.Pipe()
		defer cliApp.Close()
		directProxySide, directRemoteSide := net.Pipe()

		u, _ := ParseRequestURI("https://empty-before-send.example.com:443")
		si := siteStat.GetVisitCnt(u)
		sv := newServerConn(directConn{&resetDirectConn{directProxySide}}, u.HostPort, si)

		relayDone := make(chan struct{})
		go func() {
			defer close(relayDone)
			relaySocksWithRetry(cliProxySide, u, si, sv)
		}()

		// Reset direct connection immediately before client sends any byte
		directRemoteSide.Close()

		go func() {
			buf := make([]byte, 64)
			n, err := parentCli.Read(buf)
			if err != nil {
				return
			}
			parentCli.Write(append([]byte("reconnected:"), buf[:n]...))
			parentCli.Close()
		}()

		cliApp.SetDeadline(time.Now().Add(3 * time.Second))
		// Wait briefly for retry path to switch to newSV, or simply write once parent dial occurs
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && parentCalls.Load() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if parentCalls.Load() != 1 {
			t.Fatalf("expected 1 parent reconnect with zero sent bytes, got %d", parentCalls.Load())
		}

		if _, err := cliApp.Write([]byte("HELLO-AFTER-RECONNECT")); err != nil {
			t.Fatalf("write after reconnect: %v", err)
		}
		buf := make([]byte, 64)
		n, err := cliApp.Read(buf)
		if err != nil {
			t.Fatalf("read after reconnect: %v", err)
		}
		if string(buf[:n]) != "reconnected:HELLO-AFTER-RECONNECT" {
			t.Fatalf("got %q", string(buf[:n]))
		}
		cliApp.Close()
		<-relayDone
	})

	t.Run("CONNECT shouldRetry rejects non-TLS buffered bytes and allows empty/ClientHello", func(t *testing.T) {
		_, c := net.Pipe()
		defer c.Close()
		cc := &clientConn{Conn: c}
		u, _ := ParseRequestURI("https://tunnel.example.com:443")
		sv := newServerConn(directConn{c}, u.HostPort, &VisitCnt{})

		makeReq := func(body []byte) *Request {
			var r Request
			r.reset()
			r.Method = "CONNECT"
			r.URL = u
			r.isConnect = true
			r.setState(rsCreated)
			r.tryOnce()
			r.raw.Write(body)
			return &r
		}

		if cc.shouldRetry(makeReq([]byte("POST /submit HTTP/1.1\r\n\r\n")), sv, RetryError{errors.New("rst")}) {
			t.Fatal("CONNECT shouldRetry must reject non-TLS buffered payload")
		}
		if !cc.shouldRetry(makeReq(nil), sv, RetryError{errors.New("rst")}) {
			t.Fatal("CONNECT shouldRetry should allow pure reconnect with empty buffer")
		}
		if !cc.shouldRetry(makeReq(sampleTLSClientHello()), sv, RetryError{errors.New("rst")}) {
			t.Fatal("CONNECT shouldRetry should allow TLS ClientHello replay")
		}
		if !bytes.Equal(makeReq(sampleTLSClientHello()).rawBody(), sampleTLSClientHello()) {
			t.Fatal("sanity check rawBody mismatch")
		}
	})
}
