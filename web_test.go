package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestEventRing(t *testing.T) {
	ring := newEventRing(3)
	ring.Record(RouteEvent{Protocol: "HTTP", Host: "a.com", Domain: "a.com", Action: "direct", Reason: "direct"})
	ring.Record(RouteEvent{Protocol: "CONNECT", Host: "b.com", Domain: "b.com", Action: "proxy", Reason: "always-blocked"})
	ring.Record(RouteEvent{Protocol: "SOCKS5", Host: "c.com", Domain: "c.com", Action: "race-proxy", Reason: "race-proxy"})
	ring.Record(RouteEvent{Protocol: "HTTP", Host: "d.com", Domain: "d.com", Action: "direct", Reason: "confirmed-direct"})

	all := ring.List("", "")
	if len(all) != 3 {
		t.Fatalf("len = %d, want 3 (capacity wrap)", len(all))
	}
	if all[0].Host != "d.com" || all[1].Host != "c.com" || all[2].Host != "b.com" {
		t.Fatalf("unexpected newest-first order: %+v", all)
	}

	filtered := ring.List("c.com", "race-proxy")
	if len(filtered) != 1 || filtered[0].Host != "c.com" {
		t.Fatalf("unexpected filter result: %+v", filtered)
	}

	// Concurrent stress check for -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				ring.Record(RouteEvent{Protocol: "HTTP", Host: "x.com", Action: "direct"})
				_ = ring.List("x.com", "")
			}
		}(i)
	}
	wg.Wait()

	ring.Clear()
	if got := ring.List("", ""); len(got) != 0 {
		t.Fatalf("expected empty ring after Clear, got %d", len(got))
	}
}

func TestWebAuthAndCSRF(t *testing.T) {
	origConfig := config
	origAuth := auth
	defer func() {
		config = origConfig
		auth = origAuth
	}()

	initConfig("")
	auth.required = false
	config.WebAuth = "admin:topsecret"

	h := newWebHandler()

	// Unauthenticated GET /
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET / = %d, want 401", rec.Code)
	}

	// Wrong password
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.SetBasicAuth("admin", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d, want 401", rec.Code)
	}

	// Valid auth on GET /
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "topsecret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "COW") {
		t.Fatalf("authenticated GET / failed: code=%d", rec.Code)
	}

	// POST without CSRF header rejected with 403
	req = httptest.NewRequest(http.MethodPost, "/api/reload", strings.NewReader("{}"))
	req.SetBasicAuth("admin", "topsecret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF = %d, want 403", rec.Code)
	}

	// Fallback to auth.required when config.WebAuth is empty
	config.WebAuth = ""
	config.AllowedClient = "10.1.0.0/16"
	config.UserPasswd = "alice:pass123"
	initAuth()

	// Allowed client IP passes without Basic auth
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.RemoteAddr = "10.1.2.3:50000"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allowedClient IP = %d, want 200", rec.Code)
	}

	// Non-allowed IP needs Basic auth
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.RemoteAddr = "192.168.1.9:50000"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-allowed IP without auth = %d, want 401", rec.Code)
	}
	req.SetBasicAuth("alice", "pass123")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("non-allowed IP with valid Basic auth = %d, want 200", rec.Code)
	}
}

func TestWebAPIOverridesAndParentSelection(t *testing.T) {
	origConfig := config
	origAuth := auth
	origSS := siteStat
	origParent := parentProxy
	origEvents := routeEvents
	defer func() {
		config = origConfig
		auth = origAuth
		siteStat = origSS
		parentProxy = origParent
		routeEvents = origEvents
		updateDirectList()
	}()

	tmpDir := t.TempDir()
	initConfig(filepath.Join(tmpDir, "rc"))
	config.WebAuth = "admin:pw"
	auth.required = false

	parentProxy = &backupParentPool{}
	parentProxy.add(newSocksParent("127.0.0.1:1080"))
	parentProxy.add(newSocksParent("127.0.0.1:1081"))
	bp := parentProxy.(*backupParentPool)
	bp.parent[1].fail.Store(3)

	siteStat = newSiteStat()
	siteStat.load("")
	routeEvents = newEventRing(50)

	// Mark a host temp-blocked so it shows up in /api/status and can be cleared.
	tbURL, _ := ParseRequestURI("https://tempblocked.example.org:443")
	_ = siteStat.GetVisitCnt(tbURL)
	siteStat.TempBlocked(tbURL)

	routeEvents.Record(RouteEvent{
		Protocol: "CONNECT",
		Host:     "misjudged.example.com",
		HostPort: "misjudged.example.com:443",
		Domain:   "example.com",
		Client:   "192.168.1.50",
		Action:   "direct",
		Reason:   "direct",
		Upstream: "direct",
	})

	h := newWebHandler()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.SetBasicAuth("admin", "pw")
		if method == http.MethodPost {
			req.Header.Set("X-COW-CSRF", "1")
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /api/status
	rec := doReq(http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d", rec.Code)
	}
	var st webStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if len(st.Parents) != 2 || len(st.TempBlocked) != 1 {
		t.Fatalf("unexpected parents (%d) or tempBlocked (%d)", len(st.Parents), len(st.TempBlocked))
	}

	// 2. POST /api/rule -> force blocked (with URL normalization)
	rec = doReq(http.MethodPost, "/api/rule", map[string]string{
		"site":   "https://misjudged.example.com:443/path",
		"action": "blocked",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rule blocked = %d: %s", rec.Code, rec.Body.String())
	}
	vc := siteStat.GetVisitCnt(&URL{Host: "misjudged.example.com", Domain: "example.com"})
	if !vc.AlwaysBlocked() {
		t.Fatal("misjudged.example.com should be AlwaysBlocked immediately")
	}
	blockedData, err := os.ReadFile(config.BlockedFile)
	if err != nil || !strings.Contains(string(blockedData), "misjudged.example.com") {
		t.Fatalf("blocked file missing entry: err=%v content=%q", err, string(blockedData))
	}

	// 3. POST /api/rule -> switch to direct (removes from blocked file, adds to direct file, updates PAC)
	rec = doReq(http.MethodPost, "/api/rule", map[string]string{
		"site":   "misjudged.example.com",
		"action": "direct",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rule direct = %d", rec.Code)
	}
	vc = siteStat.GetVisitCnt(&URL{Host: "misjudged.example.com", Domain: "example.com"})
	if !vc.AlwaysDirect() {
		t.Fatal("misjudged.example.com should now be AlwaysDirect")
	}
	blockedData, _ = os.ReadFile(config.BlockedFile)
	if strings.Contains(string(blockedData), "misjudged.example.com") {
		t.Fatalf("blocked file still contains misjudged.example.com: %q", string(blockedData))
	}
	if !strings.Contains(getDirectList(), `"misjudged.example.com"`) {
		t.Fatal("PAC direct list not updated immediately")
	}

	// 4. POST /api/rule -> reset removes from both files and siteStat
	rec = doReq(http.MethodPost, "/api/rule", map[string]string{
		"site":   "misjudged.example.com",
		"action": "reset",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/rule reset = %d", rec.Code)
	}
	if got := siteStat.get("misjudged.example.com"); got != nil {
		t.Fatalf("expected siteStat entry removed after reset, got %+v", got)
	}

	// 5. POST /api/parent/prefer -> switch preferred parent to index 1
	rec = doReq(http.MethodPost, "/api/parent/prefer", map[string]int{"index": 1})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/parent/prefer = %d: %s", rec.Code, rec.Body.String())
	}
	if bp.preferred.Load() != 1 || bp.parent[1].fail.Load() != 0 {
		t.Fatalf("preferred=%d fail=%d, want 1, 0", bp.preferred.Load(), bp.parent[1].fail.Load())
	}

	// 6. POST /api/clear-temp-blocked
	rec = doReq(http.MethodPost, "/api/clear-temp-blocked", map[string]string{"host": "tempblocked.example.org"})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/clear-temp-blocked = %d", rec.Code)
	}
	if len(siteStat.GetTempBlockedList()) != 0 {
		t.Fatal("expected tempBlocked list empty after clearing")
	}

	// 7. POST /api/clear-events & GET /api/events
	rec = doReq(http.MethodPost, "/api/clear-events", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/clear-events = %d", rec.Code)
	}
	rec = doReq(http.MethodGet, "/api/events", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"events":[]`) {
		t.Fatalf("GET /api/events after clear = %d %s", rec.Code, rec.Body.String())
	}

	// 8. Named parent proxy appears in /api/status alongside default pool parents
	namedParentProxies.reset()
	defer namedParentProxies.reset()
	if err := namedParentProxies.add("proxy1", 1, &socksParent{name: "proxy1", server: "127.0.0.1:1089"}); err != nil {
		t.Fatalf("add named parent: %v", err)
	}
	rec = doReq(http.MethodGet, "/api/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status (named parent) = %d", rec.Code)
	}
	var stNamed webStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &stNamed); err != nil {
		t.Fatalf("unmarshal status (named parent): %v", err)
	}
	if len(stNamed.Parents) != 3 {
		t.Fatalf("expected 3 parents (2 pool + 1 named), got %d: %+v", len(stNamed.Parents), stNamed.Parents)
	}
	lastP := stNamed.Parents[2]
	if lastP.Name != "proxy1" || !lastP.Named || lastP.Server != "127.0.0.1:1089" || lastP.Index != -1 {
		t.Fatalf("unexpected named parent status: %+v", lastP)
	}
}

func TestWebRuleDiagnoseAndTrafficStats(t *testing.T) {
	origConfig := config
	origAuth := auth
	origSS := siteStat
	origParent := parentProxy
	origNamed := namedParentProxies
	origRM := ruleManager
	defer func() {
		config = origConfig
		auth = origAuth
		siteStat = origSS
		parentProxy = origParent
		namedParentProxies = origNamed
		ruleManager = origRM
		trafficStats.Reset()
	}()

	tmpDir := t.TempDir()
	initConfig(filepath.Join(tmpDir, "rc"))
	config.WebAuth = "admin:pw"
	auth.required = false

	trafficStats.Reset()
	parentProxy = &backupParentPool{}
	parentProxy.add(newSocksParent("127.0.0.1:1080"))
	namedParentProxies = newNamedParentStore()
	_ = namedParentProxies.add("proxy1", 1, newHttpParentWithAuth("10.0.0.5:3128", "u", "p"))

	siteStat = newSiteStat()
	siteStat.load("")

	rm := newRuleManager()
	rules1, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain":"ads-and-proxy.example.com"}]}`), "json")
	rules2, _, _ := parseRuleSetBytes([]byte(`{"version":2,"rules":[{"domain_suffix":"example.com"}]}`), "json")
	rm.snapshot.Store(&ruleSnapshot{
		sets: []*compiledRuleSet{
			{cfg: RuleSetConfig{Name: "block-ads", Action: RuleActionBlock}, rules: rules1, loaded: true},
			{cfg: RuleSetConfig{Name: "proxy-p1", Action: RuleAction("proxy1")}, rules: rules2, loaded: true},
		},
	})
	ruleManager = rm

	// Record real Match hit + traffic stats
	if act, name, ok := ruleManager.Match("ads-and-proxy.example.com", 443, "tcp"); !ok || act != RuleActionBlock || name != "block-ads" {
		t.Fatalf("unexpected Match result: act=%q name=%q ok=%v", act, name, ok)
	}
	trafficStats.IncConn("direct", true)
	trafficStats.Add("direct", true, 120, 480)
	trafficStats.IncConn("proxy1 (10.0.0.5:3128)", false)
	trafficStats.Add("proxy1 (10.0.0.5:3128)", false, 200, 800)
	trafficStats.IncBlocked()

	h := newWebHandler()
	doReq := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.SetBasicAuth("admin", "pw")
		if method == http.MethodPost {
			req.Header.Set("X-COW-CSRF", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Diagnose shadowed match (block-ads wins, proxy-p1 shadowed) and verify read-only (no siteStat/hitCount mutation)
	unseenCountBefore := len(siteStat.Vcnt)
	rec := doReq(http.MethodGet, "/api/diagnose?target=https://ads-and-proxy.example.com:8443/path&network=tcp")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnose = %d: %s", rec.Code, rec.Body.String())
	}
	var d1 RouteDiagnosis
	if err := json.Unmarshal(rec.Body.Bytes(), &d1); err != nil {
		t.Fatalf("unmarshal diag 1: %v", err)
	}
	if d1.Action != "block" || d1.Reason != "ruleset:block-ads" || len(d1.MatchedSets) != 2 ||
		!d1.MatchedSets[0].Winner || d1.MatchedSets[1].Winner || d1.PortAllowed {
		t.Fatalf("unexpected diag 1: %+v", d1)
	}
	if len(siteStat.Vcnt) != unseenCountBefore {
		t.Fatalf("diagnose must not mutate siteStat.Vcnt: before=%d after=%d", unseenCountBefore, len(siteStat.Vcnt))
	}

	// 2. Diagnose named HTTP proxy match
	rec = doReq(http.MethodGet, "/api/diagnose?target=sub.example.com&port=443&network=udp")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnose udp = %d: %s", rec.Code, rec.Body.String())
	}
	var d2 RouteDiagnosis
	_ = json.Unmarshal(rec.Body.Bytes(), &d2)
	if d2.Action != "proxy" || d2.ProxyName != "proxy1" || !strings.Contains(d2.Upstream, "http://10.0.0.5:3128") || !d2.PortAllowed {
		t.Fatalf("unexpected diag 2: %+v", d2)
	}

	// 3. Verify ruleSet HitCount was NOT incremented by diagnostics (still 1 / 0) and /api/status returns TrafficSnapshot
	rec = doReq(http.MethodGet, "/api/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d", rec.Code)
	}
	var st webStatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.RuleSets[0].HitCount != 1 || st.RuleSets[1].HitCount != 0 {
		t.Fatalf("unexpected ruleSet hitCounts: %+v", st.RuleSets)
	}
	if st.Traffic.TotalTxBytes != 320 || st.Traffic.TotalRxBytes != 1280 || st.Traffic.BlockedRequests != 1 || len(st.Traffic.ByUpstream) != 2 {
		t.Fatalf("unexpected traffic snapshot: %+v", st.Traffic)
	}

	// 4. POST /api/reset-traffic requires CSRF and resets counters
	noCSRF := httptest.NewRequest(http.MethodPost, "/api/reset-traffic", nil)
	noCSRF.SetBasicAuth("admin", "pw")
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRF)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("reset-traffic without CSRF = %d, want 403", noCSRFRec.Code)
	}

	rec = doReq(http.MethodPost, "/api/reset-traffic")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/reset-traffic = %d", rec.Code)
	}
	if snap := trafficStats.Snapshot(); snap.TotalTxBytes != 0 || snap.TotalRxBytes != 0 || snap.BlockedRequests != 0 {
		t.Fatalf("expected zeroed traffic stats after reset, got %+v", snap)
	}

	// 5. Runtime health metrics & fault summary API (/api/status, /api/faults, /api/clear-faults)
	_ = faultStore.Clear()
	faultStore.Record("upstream-socks", "example.com:443", "127.0.0.1:1080", "error 1 (General SOCKS server failure)")
	faultStore.Record("tproxy-udp", "8.8.8.8:53", "direct", "operation not permitted")

	rec = doReq(http.MethodGet, "/api/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d", rec.Code)
	}
	var stHealth webStatusResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &stHealth)
	if stHealth.Runtime.Goroutines <= 0 || stHealth.Runtime.FaultCount < 2 || len(stHealth.Faults) < 2 {
		t.Fatalf("expected runtime metrics and faults in /api/status, got runtime=%+v faults=%+v", stHealth.Runtime, stHealth.Faults)
	}

	rec = doReq(http.MethodGet, "/api/faults?category=upstream-socks")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "General SOCKS server failure") {
		t.Fatalf("GET /api/faults filter failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	noCSRFClear := httptest.NewRequest(http.MethodPost, "/api/clear-faults", nil)
	noCSRFClear.SetBasicAuth("admin", "pw")
	noCSRFClearRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFClearRec, noCSRFClear)
	if noCSRFClearRec.Code != http.StatusForbidden {
		t.Fatalf("clear-faults without CSRF = %d, want 403", noCSRFClearRec.Code)
	}

	rec = doReq(http.MethodPost, "/api/clear-faults")
	if rec.Code != http.StatusOK || faultStore.Count() != 0 {
		t.Fatalf("POST /api/clear-faults failed: code=%d count=%d", rec.Code, faultStore.Count())
	}
}
