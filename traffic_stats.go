package main

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const maxTrafficBuckets = 64

type TrafficBucketSnapshot struct {
	Upstream    string `json:"upstream"`
	Direct      bool   `json:"direct"`
	TxBytes     int64  `json:"txBytes"`
	RxBytes     int64  `json:"rxBytes"`
	Connections int64  `json:"connections"`
}

type TrafficSnapshot struct {
	TotalTxBytes      int64                   `json:"totalTxBytes"`
	TotalRxBytes      int64                   `json:"totalRxBytes"`
	DirectTxBytes     int64                   `json:"directTxBytes"`
	DirectRxBytes     int64                   `json:"directRxBytes"`
	ProxyTxBytes      int64                   `json:"proxyTxBytes"`
	ProxyRxBytes      int64                   `json:"proxyRxBytes"`
	TxBytesPerSec     float64                 `json:"txBytesPerSec"`
	RxBytesPerSec     float64                 `json:"rxBytesPerSec"`
	TotalConnections  int64                   `json:"totalConnections"`
	DirectConnections int64                   `json:"directConnections"`
	ProxyConnections  int64                   `json:"proxyConnections"`
	BlockedRequests   int64                   `json:"blockedRequests"`
	ByUpstream        []TrafficBucketSnapshot `json:"byUpstream"`
}

type trafficBucket struct {
	upstream string
	direct   bool
	txBytes  atomic.Int64
	rxBytes  atomic.Int64
	conns    atomic.Int64
}

type TrafficStats struct {
	totalTx    atomic.Int64
	totalRx    atomic.Int64
	directTx   atomic.Int64
	directRx   atomic.Int64
	proxyTx    atomic.Int64
	proxyRx    atomic.Int64
	totalConns atomic.Int64
	dirConns   atomic.Int64
	proxyConns atomic.Int64
	blockedReq atomic.Int64

	mu         sync.RWMutex
	byUpstream map[string]*trafficBucket

	rateMu       sync.Mutex
	lastSampleAt time.Time
	lastSampleTx int64
	lastSampleRx int64
	lastTxPerSec float64
	lastRxPerSec float64
}

func newTrafficStats() *TrafficStats {
	return &TrafficStats{
		byUpstream:   make(map[string]*trafficBucket),
		lastSampleAt: time.Now(),
	}
}

var trafficStats = newTrafficStats()

func (ts *TrafficStats) getOrCreateBucket(upstream string, direct bool) *trafficBucket {
	if upstream == "" {
		if direct {
			upstream = "direct"
		} else {
			upstream = "proxy"
		}
	}
	key := upstream
	if direct {
		key = "direct"
		upstream = "direct"
	}

	ts.mu.RLock()
	b := ts.byUpstream[key]
	ts.mu.RUnlock()
	if b != nil {
		return b
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	if b = ts.byUpstream[key]; b != nil {
		return b
	}
	if len(ts.byUpstream) >= maxTrafficBuckets {
		return nil
	}
	b = &trafficBucket{
		upstream: upstream,
		direct:   direct,
	}
	ts.byUpstream[key] = b
	return b
}

func (ts *TrafficStats) Add(upstream string, direct bool, tx, rx int64) {
	if tx <= 0 && rx <= 0 {
		return
	}
	if tx > 0 {
		ts.totalTx.Add(tx)
		if direct {
			ts.directTx.Add(tx)
		} else {
			ts.proxyTx.Add(tx)
		}
	}
	if rx > 0 {
		ts.totalRx.Add(rx)
		if direct {
			ts.directRx.Add(rx)
		} else {
			ts.proxyRx.Add(rx)
		}
	}
	if b := ts.getOrCreateBucket(upstream, direct); b != nil {
		if tx > 0 {
			b.txBytes.Add(tx)
		}
		if rx > 0 {
			b.rxBytes.Add(rx)
		}
	}
}

func (ts *TrafficStats) IncConn(upstream string, direct bool) {
	ts.totalConns.Add(1)
	if direct {
		ts.dirConns.Add(1)
	} else {
		ts.proxyConns.Add(1)
	}
	if b := ts.getOrCreateBucket(upstream, direct); b != nil {
		b.conns.Add(1)
	}
}

func (ts *TrafficStats) IncBlocked() {
	ts.blockedReq.Add(1)
}

func (ts *TrafficStats) Reset() {
	ts.totalTx.Store(0)
	ts.totalRx.Store(0)
	ts.directTx.Store(0)
	ts.directRx.Store(0)
	ts.proxyTx.Store(0)
	ts.proxyRx.Store(0)
	ts.totalConns.Store(0)
	ts.dirConns.Store(0)
	ts.proxyConns.Store(0)
	ts.blockedReq.Store(0)

	ts.mu.Lock()
	ts.byUpstream = make(map[string]*trafficBucket)
	ts.mu.Unlock()

	ts.rateMu.Lock()
	ts.lastSampleAt = time.Now()
	ts.lastSampleTx = 0
	ts.lastSampleRx = 0
	ts.lastTxPerSec = 0
	ts.lastRxPerSec = 0
	ts.rateMu.Unlock()
}

func (ts *TrafficStats) Snapshot() TrafficSnapshot {
	totTx := ts.totalTx.Load()
	totRx := ts.totalRx.Load()

	now := time.Now()
	ts.rateMu.Lock()
	if ts.lastSampleAt.IsZero() {
		ts.lastSampleAt = now
		ts.lastSampleTx = totTx
		ts.lastSampleRx = totRx
	} else if elapsed := now.Sub(ts.lastSampleAt); elapsed >= 500*time.Millisecond {
		sec := elapsed.Seconds()
		dTx := totTx - ts.lastSampleTx
		dRx := totRx - ts.lastSampleRx
		if dTx < 0 {
			dTx = 0
		}
		if dRx < 0 {
			dRx = 0
		}
		ts.lastTxPerSec = float64(dTx) / sec
		ts.lastRxPerSec = float64(dRx) / sec
		ts.lastSampleAt = now
		ts.lastSampleTx = totTx
		ts.lastSampleRx = totRx
	}
	txPerSec := ts.lastTxPerSec
	rxPerSec := ts.lastRxPerSec
	ts.rateMu.Unlock()

	ts.mu.RLock()
	buckets := make([]TrafficBucketSnapshot, 0, len(ts.byUpstream))
	for _, b := range ts.byUpstream {
		buckets = append(buckets, TrafficBucketSnapshot{
			Upstream:    b.upstream,
			Direct:      b.direct,
			TxBytes:     b.txBytes.Load(),
			RxBytes:     b.rxBytes.Load(),
			Connections: b.conns.Load(),
		})
	}
	ts.mu.RUnlock()

	sort.Slice(buckets, func(i, j int) bool {
		ti := buckets[i].TxBytes + buckets[i].RxBytes
		tj := buckets[j].TxBytes + buckets[j].RxBytes
		if ti != tj {
			return ti > tj
		}
		return buckets[i].Upstream < buckets[j].Upstream
	})

	return TrafficSnapshot{
		TotalTxBytes:      totTx,
		TotalRxBytes:      totRx,
		DirectTxBytes:     ts.directTx.Load(),
		DirectRxBytes:     ts.directRx.Load(),
		ProxyTxBytes:      ts.proxyTx.Load(),
		ProxyRxBytes:      ts.proxyRx.Load(),
		TxBytesPerSec:     txPerSec,
		RxBytesPerSec:     rxPerSec,
		TotalConnections:  ts.totalConns.Load(),
		DirectConnections: ts.dirConns.Load(),
		ProxyConnections:  ts.proxyConns.Load(),
		BlockedRequests:   ts.blockedReq.Load(),
		ByUpstream:        buckets,
	}
}
