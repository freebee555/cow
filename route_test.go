package main

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestRaceConnect(t *testing.T) {
	origParent := parentProxy
	origSS := siteStat
	origConfig := config
	origDialer := directDialer
	defer func() {
		parentProxy = origParent
		siteStat = origSS
		config = origConfig
		directDialer = origDialer
	}()

	t.Run("fast direct wins without calling parent", func(t *testing.T) {
		siteStat = newSiteStat()
		initConfig("")
		config.RaceDelay = 200 * time.Millisecond

		var parentCalled atomic.Bool
		parentProxy = &mockParentPoolForRetry{
			dial: func(*URL) (net.Conn, error) {
				parentCalled.Store(true)
				return nil, errors.New("should not be called")
			},
		}
		directDialer = func(*URL, *VisitCnt) (net.Conn, error) {
			c1, c2 := net.Pipe()
			c2.Close()
			return directConn{c1}, nil
		}

		u, _ := ParseRequestURI("https://fast-direct.example.com:443")
		vc := siteStat.GetVisitCnt(u)
		conn, err := routeConnect(u, vc)
		if err != nil {
			t.Fatalf("routeConnect failed: %v", err)
		}
		conn.Close()
		if parentCalled.Load() {
			t.Fatal("parent proxy should not be called when direct finishes before raceDelay")
		}
	})

	t.Run("slow direct triggers parent win and closes slow direct conn", func(t *testing.T) {
		siteStat = newSiteStat()
		initConfig("")
		config.RaceDelay = 40 * time.Millisecond

		directClosed := make(chan struct{})
		directRelease := make(chan struct{})
		directDialer = func(*URL, *VisitCnt) (net.Conn, error) {
			<-directRelease
			c1, c2 := net.Pipe()
			go func() {
				buf := make([]byte, 1)
				_, _ = c2.Read(buf)
				close(directClosed)
			}()
			return directConn{c1}, nil
		}
		parentProxy = &mockParentPoolForRetry{
			dial: func(*URL) (net.Conn, error) {
				c1, c2 := net.Pipe()
				c2.Close()
				return socksConn{Conn: c1, parent: newSocksParent("mock:1080")}, nil
			},
		}

		u, _ := ParseRequestURI("https://slow-blackhole.example.com:443")
		vc := siteStat.GetVisitCnt(u)
		conn, err := routeConnect(u, vc)
		if err != nil {
			t.Fatalf("routeConnect failed: %v", err)
		}
		if _, ok := conn.(socksConn); !ok {
			t.Fatalf("expected parent socksConn to win race, got %T", conn)
		}
		conn.Close()

		// Release slow direct dialer and verify loser conn gets closed by cleanup goroutine.
		close(directRelease)
		select {
		case <-directClosed:
		case <-time.After(2 * time.Second):
			t.Fatal("slow losing direct connection was not closed")
		}
	})

	t.Run("fast direct failure falls back immediately without waiting raceDelay", func(t *testing.T) {
		siteStat = newSiteStat()
		initConfig("")
		config.RaceDelay = 2 * time.Second

		directDialer = func(*URL, *VisitCnt) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		parentProxy = &mockParentPoolForRetry{
			dial: func(*URL) (net.Conn, error) {
				c1, c2 := net.Pipe()
				c2.Close()
				return socksConn{Conn: c1, parent: newSocksParent("mock:1080")}, nil
			},
		}

		u, _ := ParseRequestURI("https://refused.example.com:443")
		vc := siteStat.GetVisitCnt(u)
		start := time.Now()
		conn, err := routeConnect(u, vc)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("routeConnect failed: %v", err)
		}
		conn.Close()
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("fallback took %v, expected immediate fallback without waiting raceDelay", elapsed)
		}
		if !vc.AsTempBlocked() {
			t.Error("expected TempBlocked to be marked when direct failed and parent succeeded")
		}
	})

	t.Run("confirmed direct skips racing", func(t *testing.T) {
		siteStat = newSiteStat()
		initConfig("")
		config.RaceDelay = 20 * time.Millisecond

		var parentCalled atomic.Bool
		parentProxy = &mockParentPoolForRetry{
			dial: func(*URL) (net.Conn, error) {
				parentCalled.Store(true)
				return nil, errors.New("should not race confirmed direct")
			},
		}
		directDialer = func(*URL, *VisitCnt) (net.Conn, error) {
			time.Sleep(60 * time.Millisecond)
			c1, c2 := net.Pipe()
			c2.Close()
			return directConn{c1}, nil
		}

		u, _ := ParseRequestURI("https://confirmed.example.com:443")
		vc := siteStat.GetVisitCnt(u)
		for i := 0; i < directDelta; i++ {
			vc.DirectVisit()
		}
		conn, err := routeConnect(u, vc)
		if err != nil {
			t.Fatalf("routeConnect failed: %v", err)
		}
		conn.Close()
		if parentCalled.Load() {
			t.Fatal("confirmed direct site should not trigger parent race")
		}
	})
}
