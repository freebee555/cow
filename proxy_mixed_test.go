package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMixedProxyRoutesHTTPAndSOCKS5(t *testing.T) {
	origAuth := auth
	origConfig := config
	origListen := listenProxy
	defer func() {
		auth = origAuth
		config = origConfig
		listenProxy = origListen
		initSelfListenAddr()
	}()

	auth.required = false
	initConfig("")
	hp := newHttpProxy("127.0.0.1:7777", "127.0.0.1:7777")
	listenProxy = []Proxy{&mixedProxy{hp: hp}}
	initSelfListenAddr()

	t.Run("routes HTTP GET /pac to HTTP handler", func(t *testing.T) {
		srv, cli := net.Pipe()
		wrapped := &pipeAddrConn{
			Conn:   srv,
			local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 7777},
			remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 51000},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleMixedConnection(wrapped, hp)
		}()

		cli.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := cli.Write([]byte("GET /pac HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n")); err != nil {
			t.Fatalf("write HTTP request: %v", err)
		}
		respBytes, err := io.ReadAll(cli)
		if err != nil {
			t.Fatalf("read PAC response: %v", err)
		}
		resp := string(respBytes)
		if !strings.Contains(resp, "200 OK") || !strings.Contains(resp, "FindProxyForURL") {
			t.Fatalf("unexpected mixed HTTP PAC response: %q", resp)
		}
		cli.Close()
		<-done
	})

	t.Run("routes 0x05 byte to SOCKS5 handler", func(t *testing.T) {
		srv, cli := net.Pipe()
		defer cli.Close()
		wrapped := &pipeAddrConn{
			Conn:   srv,
			local:  &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 7777},
			remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 51001},
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			handleMixedConnection(wrapped, hp)
		}()

		cli.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := cli.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatalf("write SOCKS5 method negotiation: %v", err)
		}
		m := make([]byte, 2)
		if _, err := io.ReadFull(cli, m); err != nil {
			t.Fatalf("read SOCKS5 method reply: %v", err)
		}
		if m[0] != 0x05 || m[1] != 0x00 {
			t.Fatalf("got {0x%02x, 0x%02x}, want {0x05, 0x00}", m[0], m[1])
		}
		// Send disallowed port 9999 so handler returns cleanly with 0x02
		cli.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x27, 0x0F})
		rep := make([]byte, 10)
		if _, err := io.ReadFull(cli, rep); err != nil {
			t.Fatalf("read SOCKS5 reply: %v", err)
		}
		if rep[1] != 0x02 {
			t.Fatalf("got SOCKS5 reply 0x%02x, want 0x02", rep[1])
		}
		cli.Close()
		<-done
	})
}
