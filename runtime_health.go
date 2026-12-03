package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxFaultEntries = 100
	faultDedupWindow       = 60 * time.Second
	faultFlushInterval     = 5 * time.Second
	maxFaultMsgLen         = 300
)

type RuntimeHealth struct {
	activeTProxyUDPFlows        atomic.Int64
	activeTProxySharedUpstreams atomic.Int64
	udpDroppedPackets           atomic.Int64
	udpReplyFailures            atomic.Int64
	tcpAcceptErrors             atomic.Int64
	tcpRejectedClients          atomic.Int64
}

var runtimeHealth = &RuntimeHealth{}

func (h *RuntimeHealth) IncTProxyFlow() int64   { return h.activeTProxyUDPFlows.Add(1) }
func (h *RuntimeHealth) DecTProxyFlow() int64   { return h.activeTProxyUDPFlows.Add(-1) }
func (h *RuntimeHealth) IncTProxyShared() int64 { return h.activeTProxySharedUpstreams.Add(1) }
func (h *RuntimeHealth) DecTProxyShared() int64 { return h.activeTProxySharedUpstreams.Add(-1) }
func (h *RuntimeHealth) IncUDPDrop() int64      { return h.udpDroppedPackets.Add(1) }
func (h *RuntimeHealth) IncUDPReplyFail() int64 { return h.udpReplyFailures.Add(1) }
func (h *RuntimeHealth) IncTCPAcceptErr() int64 { return h.tcpAcceptErrors.Add(1) }
func (h *RuntimeHealth) IncTCPReject() int64    { return h.tcpRejectedClients.Add(1) }

func (h *RuntimeHealth) ResetCounters() {
	h.udpDroppedPackets.Store(0)
	h.udpReplyFailures.Store(0)
	h.tcpAcceptErrors.Store(0)
	h.tcpRejectedClients.Store(0)
}

type RuntimeMetricsSnapshot struct {
	ActiveTCPConns              int32  `json:"activeTcpConns"`
	ActiveUDPFlows              int64  `json:"activeUdpFlows"`
	ActiveSocksUDPSessions      int64  `json:"activeSocksUdpSessions"`
	ActiveTProxyUDPFlows        int64  `json:"activeTproxyUdpFlows"`
	ActiveTProxySharedUpstreams int64  `json:"activeTproxySharedUpstreams"`
	Goroutines                  int    `json:"goroutines"`
	MemAllocBytes               uint64 `json:"memAllocBytes"`
	MemSysBytes                 uint64 `json:"memSysBytes"`
	MemHeapInuseBytes           uint64 `json:"memHeapInuseBytes"`
	MemNumGC                    uint32 `json:"memNumGC"`
	UDPDroppedPackets           int64  `json:"udpDroppedPackets"`
	UDPReplyFailures            int64  `json:"udpReplyFailures"`
	TCPAcceptErrors             int64  `json:"tcpAcceptErrors"`
	TCPRejectedClients          int64  `json:"tcpRejectedClients"`
	FaultCount                  int    `json:"faultCount"`
}

func (h *RuntimeHealth) Snapshot() RuntimeMetricsSnapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	socksUDP := activeSocksUDPSessions.Load()
	if socksUDP < 0 {
		socksUDP = 0
	}
	tproxyFlows := h.activeTProxyUDPFlows.Load()
	if tproxyFlows < 0 {
		tproxyFlows = 0
	}
	tproxyShared := h.activeTProxySharedUpstreams.Load()
	if tproxyShared < 0 {
		tproxyShared = 0
	}
	tcpConns := getCliCnt()
	if tcpConns < 0 {
		tcpConns = 0
	}

	return RuntimeMetricsSnapshot{
		ActiveTCPConns:              tcpConns,
		ActiveUDPFlows:              socksUDP + tproxyFlows,
		ActiveSocksUDPSessions:      socksUDP,
		ActiveTProxyUDPFlows:        tproxyFlows,
		ActiveTProxySharedUpstreams: tproxyShared,
		Goroutines:                  runtime.NumGoroutine(),
		MemAllocBytes:               ms.Alloc,
		MemSysBytes:                 ms.Sys,
		MemHeapInuseBytes:           ms.HeapInuse,
		MemNumGC:                    ms.NumGC,
		UDPDroppedPackets:           h.udpDroppedPackets.Load(),
		UDPReplyFailures:            h.udpReplyFailures.Load(),
		TCPAcceptErrors:             h.tcpAcceptErrors.Load(),
		TCPRejectedClients:          h.tcpRejectedClients.Load(),
		FaultCount:                  faultStore.Count(),
	}
}

type FaultEntry struct {
	ID        uint64 `json:"id"`
	Category  string `json:"category"`
	Target    string `json:"target,omitempty"`
	Upstream  string `json:"upstream,omitempty"`
	Message   string `json:"message"`
	Count     int64  `json:"count"`
	FirstSeen string `json:"firstSeen"`
	LastSeen  string `json:"lastSeen"`

	lastAt time.Time
}

type FaultStore struct {
	mu            sync.Mutex
	maxEntries    int
	nextID        uint64
	entries       []FaultEntry // newest first
	path          string
	dirty         bool
	saveScheduled bool
	saveTimer     *time.Timer
	now           func() time.Time

	persistMu sync.Mutex
}

func newFaultStore(maxEntries int) *FaultStore {
	if maxEntries <= 0 {
		maxEntries = defaultMaxFaultEntries
	}
	return &FaultStore{
		maxEntries: maxEntries,
		now:        time.Now,
	}
}

var faultStore = newFaultStore(defaultMaxFaultEntries)

func truncateFaultMsg(msg string) string {
	s := strings.TrimSpace(msg)
	if len(s) <= maxFaultMsgLen {
		return s
	}
	return s[:maxFaultMsgLen-3] + "..."
}

func (fs *FaultStore) Record(category, target, upstream, message string) {
	msg := truncateFaultMsg(message)
	if msg == "" {
		return
	}
	cat := strings.TrimSpace(category)
	if cat == "" {
		cat = "general"
	}
	tgt := strings.TrimSpace(target)
	up := strings.TrimSpace(upstream)

	nowFn := fs.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	nowStr := now.Format(time.RFC3339)

	fs.mu.Lock()
	matchedIdx := -1
	for i := range fs.entries {
		e := &fs.entries[i]
		if e.Category == cat && e.Target == tgt && e.Upstream == up && e.Message == msg {
			last := e.lastAt
			if last.IsZero() && e.LastSeen != "" {
				if parsed, err := time.Parse(time.RFC3339, e.LastSeen); err == nil {
					last = parsed
				}
			}
			if !last.IsZero() && now.Sub(last) <= faultDedupWindow {
				matchedIdx = i
			}
			break
		}
	}

	if matchedIdx >= 0 {
		e := fs.entries[matchedIdx]
		e.Count++
		e.LastSeen = nowStr
		e.lastAt = now
		if matchedIdx > 0 {
			copy(fs.entries[1:matchedIdx+1], fs.entries[0:matchedIdx])
			fs.entries[0] = e
		} else {
			fs.entries[0] = e
		}
	} else {
		fs.nextID++
		entry := FaultEntry{
			ID:        fs.nextID,
			Category:  cat,
			Target:    tgt,
			Upstream:  up,
			Message:   msg,
			Count:     1,
			FirstSeen: nowStr,
			LastSeen:  nowStr,
			lastAt:    now,
		}
		fs.entries = append([]FaultEntry{entry}, fs.entries...)
		if len(fs.entries) > fs.maxEntries {
			fs.entries = fs.entries[:fs.maxEntries]
		}
	}

	fs.dirty = true
	if fs.path != "" && !fs.saveScheduled {
		fs.saveScheduled = true
		fs.saveTimer = time.AfterFunc(faultFlushInterval, func() {
			_ = fs.Flush()
		})
	}
	fs.mu.Unlock()
}

func (fs *FaultStore) Load(path string) error {
	fs.mu.Lock()
	fs.path = path
	fs.mu.Unlock()
	if path == "" {
		return nil
	}

	data, err := readFileLimited(path, 2<<20)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var loaded []FaultEntry
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("decode faults file %s: %w", path, err)
	}
	if len(loaded) > fs.maxEntries {
		loaded = loaded[:fs.maxEntries]
	}

	fs.mu.Lock()
	var maxID uint64
	for i := range loaded {
		if loaded[i].ID > maxID {
			maxID = loaded[i].ID
		}
		if loaded[i].LastSeen != "" {
			if parsed, perr := time.Parse(time.RFC3339, loaded[i].LastSeen); perr == nil {
				loaded[i].lastAt = parsed
			}
		}
	}
	fs.entries = loaded
	if maxID > fs.nextID {
		fs.nextID = maxID
	}
	fs.dirty = false
	fs.mu.Unlock()
	return nil
}

func (fs *FaultStore) Flush() error {
	fs.mu.Lock()
	path := fs.path
	if fs.saveTimer != nil {
		fs.saveTimer.Stop()
		fs.saveTimer = nil
	}
	fs.saveScheduled = false
	if path == "" {
		fs.dirty = false
		fs.mu.Unlock()
		return nil
	}
	if !fs.dirty {
		fs.mu.Unlock()
		return nil
	}
	snapshot := make([]FaultEntry, len(fs.entries))
	copy(snapshot, fs.entries)
	fs.dirty = false
	fs.mu.Unlock()

	if snapshot == nil {
		snapshot = []FaultEntry{}
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	fs.persistMu.Lock()
	defer fs.persistMu.Unlock()
	return writeFileBytesAtomic(path, data)
}

func (fs *FaultStore) Count() int {
	fs.mu.Lock()
	n := len(fs.entries)
	fs.mu.Unlock()
	return n
}

func (fs *FaultStore) List(category string) []FaultEntry {
	cat := strings.TrimSpace(strings.ToLower(category))
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.entries) == 0 {
		return []FaultEntry{}
	}
	out := make([]FaultEntry, 0, len(fs.entries))
	for _, e := range fs.entries {
		if cat != "" && strings.ToLower(e.Category) != cat {
			continue
		}
		e.lastAt = time.Time{}
		out = append(out, e)
	}
	return out
}

func (fs *FaultStore) Clear() error {
	fs.mu.Lock()
	fs.entries = nil
	if fs.saveTimer != nil {
		fs.saveTimer.Stop()
		fs.saveTimer = nil
	}
	fs.saveScheduled = false
	fs.dirty = true
	fs.mu.Unlock()
	return fs.Flush()
}

func initFaultStore() {
	if err := faultStore.Load(config.FaultFile); err != nil {
		errl.Printf("warning: failed to load faults summary (%s): %v\n", config.FaultFile, err)
	}
}
