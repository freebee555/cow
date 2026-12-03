package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRuntimeHealthCountersAndFaultPersistence(t *testing.T) {
	// 1. Concurrent counter updates under -race
	h := &RuntimeHealth{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				h.IncTProxyFlow()
				h.IncTProxyShared()
				h.IncUDPDrop()
				h.IncUDPReplyFail()
				h.IncTCPAcceptErr()
				h.IncTCPReject()
				h.DecTProxyShared()
				h.DecTProxyFlow()
			}
		}()
	}
	wg.Wait()

	snap := h.Snapshot()
	if snap.ActiveTProxyUDPFlows != 0 || snap.ActiveTProxySharedUpstreams != 0 {
		t.Fatalf("expected balanced active TPROXY gauges to return to 0, got flows=%d shared=%d",
			snap.ActiveTProxyUDPFlows, snap.ActiveTProxySharedUpstreams)
	}
	if snap.UDPDroppedPackets != 200 || snap.UDPReplyFailures != 200 || snap.TCPAcceptErrors != 200 || snap.TCPRejectedClients != 200 {
		t.Fatalf("unexpected counter totals: %+v", snap)
	}
	if snap.Goroutines <= 0 || snap.MemSysBytes == 0 {
		t.Fatalf("expected valid goroutine and memory stats: %+v", snap)
	}

	h.ResetCounters()
	snap2 := h.Snapshot()
	if snap2.UDPDroppedPackets != 0 || snap2.UDPReplyFailures != 0 || snap2.TCPAcceptErrors != 0 || snap2.TCPRejectedClients != 0 {
		t.Fatalf("expected counters reset to 0, got %+v", snap2)
	}

	// 2. FaultStore deduplication, message truncation, cap, persistence & Clear
	dir := t.TempDir()
	faultPath := filepath.Join(dir, "faults.json")

	now := time.Date(2026, 12, 3, 20, 0, 0, 0, time.UTC)
	fs := newFaultStore(3)
	fs.now = func() time.Time { return now }
	if err := fs.Load(faultPath); err != nil {
		t.Fatalf("initial Load: %v", err)
	}

	fs.Record("upstream-socks", "a.com:443", "127.0.0.1:1080", "error 1 (General SOCKS server failure)")
	now = now.Add(10 * time.Second)
	fs.Record("upstream-socks", "a.com:443", "127.0.0.1:1080", "error 1 (General SOCKS server failure)")
	list := fs.List("")
	if len(list) != 1 || list[0].Count != 2 {
		t.Fatalf("expected 1 deduplicated fault with count=2, got %+v", list)
	}

	// Beyond 60s dedup window creates new entry; exceeding cap drops oldest
	now = now.Add(70 * time.Second)
	fs.Record("tproxy-udp", "1.1.1.1:53", "direct", strings.Repeat("x", 400))
	fs.Record("ruleset", "ads", "https://example.com/ads.srs", "HTTP 503")
	fs.Record("accept", "0.0.0.0:7777", "mixed", "too many open files")

	list = fs.List("")
	if len(list) != 3 {
		t.Fatalf("expected capped fault count 3, got %d", len(list))
	}
	if list[0].Category != "accept" {
		t.Fatalf("expected newest entry first, got %s", list[0].Category)
	}
	for _, e := range list {
		if len(e.Message) > maxFaultMsgLen {
			t.Fatalf("expected truncated message <= %d chars, got %d", maxFaultMsgLen, len(e.Message))
		}
	}
	if got := fs.List("ruleset"); len(got) != 1 || got[0].Target != "ads" {
		t.Fatalf("category filter mismatch: %+v", got)
	}

	if err := fs.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	raw, err := os.ReadFile(faultPath)
	if err != nil || !strings.Contains(string(raw), "too many open files") {
		t.Fatalf("faults.json missing persisted entry: err=%v raw=%q", err, string(raw))
	}

	// Reload into fresh FaultStore
	fs2 := newFaultStore(3)
	if err := fs2.Load(faultPath); err != nil {
		t.Fatalf("reload Load: %v", err)
	}
	if fs2.Count() != 3 || fs2.List("")[0].Message != "too many open files" {
		t.Fatalf("reloaded faults mismatch: %+v", fs2.List(""))
	}

	// Clear resets memory and persists []
	if err := fs2.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if fs2.Count() != 0 {
		t.Fatalf("expected 0 faults after Clear, got %d", fs2.Count())
	}
	rawCleared, _ := os.ReadFile(faultPath)
	if strings.TrimSpace(string(rawCleared)) != "[]" {
		t.Fatalf("expected empty JSON array after Clear, got %q", string(rawCleared))
	}
	_ = fmt.Sprintf("")
}
