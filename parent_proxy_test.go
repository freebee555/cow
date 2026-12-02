package main

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSocksParentHandshakeErrors(t *testing.T) {
	url, _ := ParseRequestURI("example.com:443")

	t.Run("method rejected returns error not nil", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			buf := make([]byte, 3)
			io.ReadFull(s, buf)
			s.Write([]byte{0x05, 0xFF})
		}()

		sp := newSocksParent("127.0.0.1:1080")
		if err := socksParentHandshake(c, sp, url); err == nil {
			t.Fatal("expected non-nil error when method rejected")
		}
	})

	t.Run("error code >= 10 does not panic", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			buf := make([]byte, 3)
			io.ReadFull(s, buf)
			s.Write([]byte{0x05, 0x00})
			reqHdr := make([]byte, 4)
			io.ReadFull(s, reqHdr)
			dlen := make([]byte, 1)
			io.ReadFull(s, dlen)
			rest := make([]byte, int(dlen[0])+2)
			io.ReadFull(s, rest)
			s.Write([]byte{0x05, 0x55, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}()

		sp := newSocksParent("127.0.0.1:1080")
		if err := socksParentHandshake(c, sp, url); err == nil {
			t.Fatal("expected error for REP=0x55")
		}
	})

	t.Run("IPv6 and domain BND.ADDR replies", func(t *testing.T) {
		cases := []struct {
			name  string
			reply []byte
		}{
			{"IPv4", []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90}},
			{"Domain", append([]byte{0x05, 0x00, 0x00, 0x03, 9}, append([]byte("localhost"), 0x00, 0x50)...)},
			{"IPv6", append([]byte{0x05, 0x00, 0x00, 0x04}, append(make([]byte, 16), 0x01, 0xbb)...)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c, s := net.Pipe()
				defer c.Close()
				defer s.Close()

				go func() {
					buf := make([]byte, 3)
					io.ReadFull(s, buf)
					s.Write([]byte{0x05, 0x00})
					reqHdr := make([]byte, 4)
					io.ReadFull(s, reqHdr)
					dlen := make([]byte, 1)
					io.ReadFull(s, dlen)
					rest := make([]byte, int(dlen[0])+2)
					io.ReadFull(s, rest)
					s.Write(tc.reply)
				}()

				sp := newSocksParent("127.0.0.1:1080")
				if err := socksParentHandshake(c, sp, url); err != nil {
					t.Fatalf("unexpected error for %s reply: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("RFC 1929 upstream auth", func(t *testing.T) {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		go func() {
			buf := make([]byte, 4)
			io.ReadFull(s, buf)
			s.Write([]byte{0x05, 0x02})

			// Read auth
			var hdr [2]byte
			io.ReadFull(s, hdr[:])
			u := make([]byte, hdr[1])
			io.ReadFull(s, u)
			var plen [1]byte
			io.ReadFull(s, plen[:])
			p := make([]byte, plen[0])
			io.ReadFull(s, p)
			if string(u) == "bob" && string(p) == "secret" {
				s.Write([]byte{0x01, 0x00})
			} else {
				s.Write([]byte{0x01, 0x01})
				return
			}

			reqHdr := make([]byte, 4)
			io.ReadFull(s, reqHdr)
			dlen := make([]byte, 1)
			io.ReadFull(s, dlen)
			rest := make([]byte, int(dlen[0])+2)
			io.ReadFull(s, rest)
			s.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		}()

		sp := newSocksParentWithAuth("127.0.0.1:1080", "bob", "secret")
		if err := socksParentHandshake(c, sp, url); err != nil {
			t.Fatalf("RFC 1929 auth failed: %v", err)
		}
	})

	t.Run("long hostname rejected", func(t *testing.T) {
		longHost := make([]byte, 300)
		for i := range longHost {
			longHost[i] = 'a'
		}
		if _, err := buildSocksConnectReq(string(longHost), 443); err == nil {
			t.Fatal("expected error for >255 byte hostname")
		}
	})

	t.Run("IPv6 target encoded as ATYP 0x04", func(t *testing.T) {
		req, err := buildSocksConnectReq("2001:4860:4860::8888", 443)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(req) != 22 || req[3] != 0x04 {
			t.Fatalf("got len=%d atyp=0x%02x, want len=22 atyp=0x04", len(req), req[3])
		}
		if gotPort := binary.BigEndian.Uint16(req[20:22]); gotPort != 443 {
			t.Fatalf("port = %d, want 443", gotPort)
		}
	})
}

type failCountingParent struct{}

func (failCountingParent) connect(*URL) (net.Conn, error) {
	return nil, io.ErrUnexpectedEOF
}
func (failCountingParent) getServer() string { return "mock" }
func (failCountingParent) genConfig() string { return "" }

func TestParentWithFailConcurrent(t *testing.T) {
	pwf := &ParentWithFail{ParentProxy: failCountingParent{}}
	url, _ := ParseRequestURI("example.com:80")

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				pwf.connect(url)
				_ = pwf.fail.Load()
				time.Sleep(time.Microsecond)
			}
		}()
	}
	wg.Wait()
}

func TestSocksParentConnectRetriesTransientEOF(t *testing.T) {
	origDialer := socksParentDialer
	origDelay := socksParentEOFRetryDelay
	defer func() {
		socksParentDialer = origDialer
		socksParentEOFRetryDelay = origDelay
	}()
	socksParentEOFRetryDelay = 5 * time.Millisecond

	targetURL, _ := ParseRequestURI("example.com:443")

	t.Run("recovers when second attempt succeeds on same proxy", func(t *testing.T) {
		var attempts atomic.Int32
		socksParentDialer = func(network, addr string, timeout time.Duration) (net.Conn, error) {
			n := attempts.Add(1)
			cli, srv := net.Pipe()
			go func() {
				defer srv.Close()
				var greet [3]byte
				if _, err := io.ReadFull(srv, greet[:]); err != nil {
					return
				}
				if n == 1 {
					// Simulate upstream dropping idle/overloaded handshake with immediate EOF
					return
				}
				_, _ = srv.Write([]byte{0x05, 0x00})
				hdr := make([]byte, 4)
				if _, err := io.ReadFull(srv, hdr); err != nil {
					return
				}
				var dlen [1]byte
				if _, err := io.ReadFull(srv, dlen[:]); err != nil {
					return
				}
				rest := make([]byte, int(dlen[0])+2)
				if _, err := io.ReadFull(srv, rest); err != nil {
					return
				}
				_, _ = srv.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				_, _ = srv.Write([]byte("OK"))
			}()
			return cli, nil
		}

		sp := newSocksParent("10.0.0.2:1081")
		sp.name = "proxy1"
		conn, err := sp.connect(targetURL)
		if err != nil {
			t.Fatalf("expected second attempt to succeed, got err: %v", err)
		}
		defer conn.Close()
		var buf [2]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil || string(buf[:]) != "OK" {
			t.Fatalf("read after handshake retry: got %q err=%v", string(buf[:]), err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts on same proxy, got %d", attempts.Load())
		}
	})

	t.Run("fails cleanly with proxy context if EOF persists", func(t *testing.T) {
		var attempts atomic.Int32
		socksParentDialer = func(network, addr string, timeout time.Duration) (net.Conn, error) {
			attempts.Add(1)
			cli, srv := net.Pipe()
			go func() {
				var greet [3]byte
				_, _ = io.ReadFull(srv, greet[:])
				srv.Close()
			}()
			return cli, nil
		}

		sp := newSocksParent("10.0.0.2:1081")
		sp.name = "proxy1"
		_, err := sp.connect(targetURL)
		if err == nil {
			t.Fatal("expected error when EOF persists")
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts.Load())
		}
		if !strings.Contains(err.Error(), "proxy1 (10.0.0.2:1081)") || !strings.Contains(err.Error(), "example.com:443") {
			t.Fatalf("expected error to include proxy label and target, got: %v", err)
		}
	})
}
