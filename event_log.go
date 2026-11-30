package main

import (
	"net"
	"strings"
	"sync"
	"time"
)

// RouteEvent captures a single routing decision for live inspection in the Web UI.
type RouteEvent struct {
	ID         uint64 `json:"id"`
	Time       string `json:"time"`
	Timestamp  int64  `json:"ts"`
	Protocol   string `json:"protocol"`
	Host       string `json:"host"`
	HostPort   string `json:"hostPort"`
	Domain     string `json:"domain"`
	Client     string `json:"client"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	Upstream   string `json:"upstream"`
	DurationMs int64  `json:"durationMs"`
	Error      string `json:"error,omitempty"`
}

// EventRing is a fixed-capacity, thread-safe circular buffer of recent RouteEvents.
type EventRing struct {
	mu     sync.Mutex
	buf    []RouteEvent
	cap    int
	next   int
	count  int
	nextID uint64
}

func newEventRing(capacity int) *EventRing {
	if capacity <= 0 {
		capacity = 200
	}
	return &EventRing{
		buf: make([]RouteEvent, capacity),
		cap: capacity,
	}
}

var routeEvents = newEventRing(200)

func (er *EventRing) Record(ev RouteEvent) {
	now := time.Now()
	if ev.Timestamp == 0 {
		ev.Timestamp = now.UnixMilli()
	}
	if ev.Time == "" {
		ev.Time = now.Format("15:04:05")
	}

	er.mu.Lock()
	er.nextID++
	ev.ID = er.nextID
	er.buf[er.next] = ev
	er.next = (er.next + 1) % er.cap
	if er.count < er.cap {
		er.count++
	}
	er.mu.Unlock()
}

// List returns events newest-first, optionally filtered by substring query and action.
func (er *EventRing) List(query, action string) []RouteEvent {
	q := strings.ToLower(strings.TrimSpace(query))
	act := strings.TrimSpace(action)

	er.mu.Lock()
	res := make([]RouteEvent, 0, er.count)
	for i := 0; i < er.count; i++ {
		idx := (er.next - 1 - i + er.cap) % er.cap
		ev := er.buf[idx]
		if act != "" && ev.Action != act {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(ev.Host), q) &&
				!strings.Contains(strings.ToLower(ev.Domain), q) &&
				!strings.Contains(strings.ToLower(ev.Client), q) &&
				!strings.Contains(strings.ToLower(ev.Reason), q) &&
				!strings.Contains(strings.ToLower(ev.Upstream), q) {
				continue
			}
		}
		res = append(res, ev)
	}
	er.mu.Unlock()
	return res
}

func (er *EventRing) Clear() {
	er.mu.Lock()
	er.next = 0
	er.count = 0
	er.mu.Unlock()
}

func remoteHost(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	s := addr.String()
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return s
}
