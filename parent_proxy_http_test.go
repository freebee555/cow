package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHTTPParentConnectAndAuth(t *testing.T) {
	origDialer := httpParentDialer
	defer func() { httpParentDialer = origDialer }()

	// 1. No-auth IPv4 target + trailing pipelined server bytes preserved via prefixConn
	httpParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			br := bufio.NewReader(c2)
			reqLine, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimSpace(reqLine) != "CONNECT example.com:443 HTTP/1.1" {
				t.Errorf("unexpected CONNECT line: %q", reqLine)
				return
			}
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			// Send 200 response together with immediate pipelined server payload
			_, _ = io.WriteString(c2, "HTTP/1.1 200 Connection Established\r\nProxy-Agent: cow-test\r\n\r\nPIPED_DATA")
			_, _ = io.Copy(c2, br)
		}()
		return c1, nil
	}

	hp := newHttpParent("127.0.0.1:8080")
	u, _ := ParseRequestURI("https://example.com:443")
	conn, err := hp.connect(u)
	if err != nil {
		t.Fatalf("hp.connect failed: %v", err)
	}
	defer conn.Close()

	if lbl := connUpstreamLabel(conn); lbl != "127.0.0.1:8080" {
		t.Fatalf("unexpected upstream label: %q", lbl)
	}
	if _, ok := conn.(httpConn); !ok {
		t.Fatalf("expected httpConn, got %T", conn)
	}

	buf := make([]byte, len("PIPED_DATA"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read pipelined prefix failed: %v", err)
	}
	if string(buf) != "PIPED_DATA" {
		t.Fatalf("expected PIPED_DATA, got %q", string(buf))
	}

	// 2. Basic auth header + IPv6 bracketed target
	var gotAuth, gotReqLine string
	headersDone := make(chan struct{})
	httpParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			br := bufio.NewReader(c2)
			reqLine, _ := br.ReadString('\n')
			gotReqLine = strings.TrimSpace(reqLine)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
				if strings.HasPrefix(strings.ToLower(line), "proxy-authorization:") {
					gotAuth = strings.TrimSpace(line[len("proxy-authorization:"):])
				}
			}
			close(headersDone)
			_, _ = io.WriteString(c2, "HTTP/1.0 200 OK\r\n\r\n")
			_, _ = io.Copy(io.Discard, br)
		}()
		return c1, nil
	}

	hpAuth := newHttpParentWithAuth("10.0.0.2:3128", "alice", "s3cr:et")
	hpAuth.name = "proxy2"
	u6 := &URL{Host: "2001:db8::1", Port: "8443", HostPort: "[2001:db8::1]:8443"}
	conn2, err := hpAuth.connect(u6)
	if err != nil {
		t.Fatalf("hpAuth.connect ipv6 failed: %v", err)
	}
	<-headersDone
	if lbl := connUpstreamLabel(conn2); lbl != "proxy2 (10.0.0.2:3128)" {
		t.Fatalf("unexpected labeled http parent: %q", lbl)
	}
	conn2.Close()

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr:et"))
	if gotReqLine != "CONNECT [2001:db8::1]:8443 HTTP/1.1" || gotAuth != wantAuth {
		t.Fatalf("reqLine=%q auth=%q wantAuth=%q", gotReqLine, gotAuth, wantAuth)
	}

	// 3. Non-2xx status code rejected without leaking password
	httpParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			br := bufio.NewReader(c2)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = io.WriteString(c2, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
		}()
		return c1, nil
	}
	if _, err := hpAuth.connect(u); err == nil || strings.Contains(err.Error(), "s3cr:et") {
		t.Fatalf("expected 407 error without secret leak, got %v", err)
	}

	// 4. CR/LF injection rejected before dialing
	httpParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		t.Fatal("should not dial on CR/LF injected host")
		return nil, errors.New("unreachable")
	}
	if _, err := hp.connect(&URL{Host: "bad.com\r\nX-Inject: 1", Port: "443"}); err == nil {
		t.Fatal("expected CR/LF host error")
	}

	// 5. Context cancellation aborts handshake immediately
	httpParentDialer = func(network, address string, timeout time.Duration) (net.Conn, error) {
		c1, _ := net.Pipe() // remote never reads or responds
		return c1, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := hp.connectContext(ctx, u); err == nil {
		t.Fatal("expected context timeout error")
	}
}

func TestHTTPParentConfigAndUDPRejection(t *testing.T) {
	origParent := parentProxy
	origNamed := namedParentProxies
	origConfig := config
	defer func() {
		parentProxy = origParent
		namedParentProxies = origNamed
		config = origConfig
	}()

	initConfig("")
	parentProxy = &backupParentPool{}
	namedParentProxies = newNamedParentStore()

	var cp configParser
	cp.ParseProxy("http://127.0.0.1:8080")
	cp.ParseNamedProxy("proxy1", "http://bob:pw@10.1.2.3:3128")

	bp := parentProxy.(*backupParentPool)
	statuses := bp.statuses()
	if len(statuses) != 1 || statuses[0].Type != "http" || statuses[0].Server != "127.0.0.1:8080" {
		t.Fatalf("unexpected backupParentPool statuses: %+v", statuses)
	}
	namedStatuses := namedParentProxies.statuses()
	if len(namedStatuses) != 1 || namedStatuses[0].Type != "http" || namedStatuses[0].Name != "proxy1" || namedStatuses[0].Server != "10.1.2.3:3128" {
		t.Fatalf("unexpected namedParentProxies statuses: %+v", namedStatuses)
	}
	if _, err := associateRuleProxyUDP("proxy1"); err == nil || !strings.Contains(err.Error(), "does not support UDP") {
		t.Fatalf("expected UDP unsupported error for HTTP proxy1, got %v", err)
	}
}
