package main

import (
	"sync"
	"time"
)

type TimeoutSet struct {
	sync.RWMutex
	time      map[string]time.Time
	timeout   time.Duration
	lastPrune time.Time
}

func NewTimeoutSet(timeout time.Duration) *TimeoutSet {
	ts := &TimeoutSet{time: make(map[string]time.Time),
		timeout: timeout,
	}
	return ts
}

func (ts *TimeoutSet) pruneExpiredLocked(now time.Time) {
	for k, t := range ts.time {
		if now.Sub(t) > ts.timeout {
			delete(ts.time, k)
		}
	}
	ts.lastPrune = now
}

func (ts *TimeoutSet) add(key string) {
	now := time.Now()
	ts.Lock()
	if len(ts.time) >= 128 && (now.Sub(ts.lastPrune) >= time.Minute || len(ts.time) >= 1024) {
		ts.pruneExpiredLocked(now)
	}
	ts.time[key] = now
	ts.Unlock()
}

func (ts *TimeoutSet) has(key string) bool {
	ts.RLock()
	t, ok := ts.time[key]
	ts.RUnlock()
	if !ok {
		return false
	}
	if time.Since(t) > ts.timeout {
		ts.del(key)
		return false
	}
	return true
}

func (ts *TimeoutSet) del(key string) {
	ts.Lock()
	delete(ts.time, key)
	ts.Unlock()
}
