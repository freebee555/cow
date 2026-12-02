package main

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func TestNetworkBad(t *testing.T) {
	if networkBad() {
		t.Error("Network by default should be good")
	}
}

func TestDateMarshal(t *testing.T) {
	d := Date(time.Date(2013, 2, 4, 0, 0, 0, 0, time.UTC))
	j, err := d.MarshalJSON()
	if err != nil {
		t.Error("Error marshalling json:", err)
	}
	if string(j) != "\"2013-02-04\"" {
		t.Error("Date marshal result wrong, got:", string(j))
	}

	err = d.UnmarshalJSON([]byte("\"2013-01-01\""))
	if err != nil {
		t.Error("Error unmarshaling Date:", err)
	}
	tm := time.Time(d)
	if tm.Year() != 2013 || tm.Month() != 1 || tm.Day() != 1 {
		t.Error("Unmarshaled date wrong, got:", tm)
	}
}

func TestSiteStatLoadStore(t *testing.T) {
	origParent := parentProxy
	const stfile = "testdata/stat"
	defer func() {
		parentProxy = origParent
		os.Remove(stfile)
		os.Remove(stfile + ".bak")
	}()
	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("127.0.0.1:1080")}},
	}

	ss := newSiteStat()
	ss.load("testdata/nosuchfile") // load buildin and user specified list
	if len(ss.GetDirectList()) == 0 {
		t.Error("builtin site should appear in direct site list even with no stat file")
	}

	url1, _ := ParseRequestURI("www.foobar.com")
	url2, _ := ParseRequestURI("img.foobar.com")
	vcnt1 := ss.GetVisitCnt(url1)
	vcnt1.DirectVisit()
	vcnt1.DirectVisit()
	vcnt1.DirectVisit()
	vcnt2 := ss.GetVisitCnt(url2)
	vcnt2.DirectVisit()

	blockurl1, _ := ParseRequestURI("blocked.com")
	blockurl2, _ := ParseRequestURI("blockeurl2.com")
	si1 := ss.GetVisitCnt(blockurl1)
	si1.BlockedVisit()
	si2 := ss.GetVisitCnt(blockurl2)
	si2.BlockedVisit()

	// make google.com with a large direct count, but plus.google.com is in blocked list
	// so it shouldn't be considered as direct site
	gurl, _ := ParseRequestURI("google.com")
	gvcnt := ss.GetVisitCnt(gurl)
	gvcnt.Direct = 100

	if err := ss.store(stfile); err != nil {
		t.Fatal("store error:", err)
	}

	ld := newSiteStat()
	if err := ld.load(stfile); err != nil {
		t.Fatal("load stat error:", err)
	}
	vc := ld.get(url1.Host)
	if vc == nil {
		t.Fatalf("load error, %s not loaded\n", url1.Host)
	}
	if vc.Direct != 3 {
		t.Errorf("load error, %s should have visit cnt 3, got: %d\n", url1.Host, vc.Direct)
	}

	vc = ld.get(blockurl1.Host)
	if vc == nil {
		t.Errorf("load error, %s not loaded\n", blockurl1.Host)
	}

	// test bulitin site
	ap, _ := ParseRequestURI("apple.com")
	si := ld.GetVisitCnt(ap)
	if !si.AlwaysDirect() {
		t.Error("builtin site apple.com should always use direct access")
	}
	tw, _ := ParseRequestURI("twitter.com")
	si = ld.GetVisitCnt(tw)
	if !si.AsBlocked() || !si.AlwaysBlocked() {
		t.Error("builtin site twitter.com should use blocked access")
	}
	plus, _ := ParseRequestURI("plus.google.com")
	si = ld.GetVisitCnt(plus)
	if !si.AsBlocked() || !si.AlwaysBlocked() {
		t.Error("builtin site plus.google.com should use blocked access")
	}

	directList := ld.GetDirectList()
	if len(directList) == 0 {
		t.Error("builtin site should appear in direct site list")
	}
	if !ld.hasBlockedHost["google.com"] {
		t.Error("google.com should have blocked host")
	}
	for _, d := range directList {
		if d == "google.com" {
			t.Errorf("direct list contains 2nd level domain which has sub host that's blocked")
		}
	}
	os.Remove(stfile)
}

func TestSiteStatVisitCnt(t *testing.T) {
	origParent := parentProxy
	defer func() { parentProxy = origParent }()
	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("127.0.0.1:1080")}},
	}

	ss := newSiteStat()

	g1, _ := ParseRequestURI("www.gtemp.com")
	g2, _ := ParseRequestURI("calendar.gtemp.com")
	g3, _ := ParseRequestURI("docs.gtemp.com")

	sg1 := ss.GetVisitCnt(g1)
	for i := 0; i < 30; i++ {
		sg1.DirectVisit()
	}
	sg2 := ss.GetVisitCnt(g2)
	sg2.DirectVisit()
	sg3 := ss.GetVisitCnt(g3)
	sg3.DirectVisit()

	if ss.hasBlockedHost[g1.Domain] {
		t.Errorf("direct domain %s should not have host at first\n", g1.Domain)
	}

	vc := ss.get(g1.Host)
	if vc == nil {
		t.Fatalf("no VisitCnt for %s\n", g1.Host)
	}
	if vc.Direct != 30 {
		t.Errorf("direct cnt for %s not correct, should be 30, got: %d\n", g1.Host, vc.Direct)
	}
	if vc.Blocked != 0 {
		t.Errorf("block cnt for %s not correct, should be 0 before blocked visit, got: %d\n", g1.Host, vc.Blocked)
	}
	if vc.rUpdated != true {
		t.Errorf("VisitCnt lvUpdated should be true after visit")
	}

	vc.BlockedVisit()
	if vc.Blocked != 1 {
		t.Errorf("blocked cnt for %s after 1 blocked visit should be 1, got: %d\n", g1.Host, vc.Blocked)
	}
	if vc.Direct != 0 {
		t.Errorf("direct cnt for %s after 1 blocked visit should be 0, got: %d\n", g1.Host, vc.Direct)
	}
	if vc.AsDirect() {
		t.Errorf("after blocked visit, a site should not be considered as direct\n")
	}

	// test blocked visit
	g4, _ := ParseRequestURI("plus.gtemp.com")
	si := ss.GetVisitCnt(g4)
	ss.TempBlocked(g4)
	// should be blocked for 2 minutes
	if !si.AsTempBlocked() {
		t.Error("should be blocked for 2 minutes after blocked visit")
	}
	si.BlockedVisit() // After temp blocked, update blocked visit count
	if si.Blocked != 1 {
		t.Errorf("blocked cnt for %s not correct, should be 1, got: %d\n", g4.Host, vc.Blocked)
	}
	vc = ss.get(g4.Host)
	if vc == nil {
		t.Fatal("no VisitCnt for ", g4.Host)
	}
	if vc.Direct != 0 {
		t.Errorf("direct cnt for %s not correct, should be 0, got: %d\n", g4.Host, vc.Direct)
	}
	if !ss.hasBlockedHost[g4.Domain] {
		t.Errorf("direct domain %s should have blocked host after blocked visit\n", g4.Domain)
	}
}

func TestSiteStatGetVisitCnt(t *testing.T) {
	origParent := parentProxy
	defer func() { parentProxy = origParent }()
	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("127.0.0.1:1080")}},
	}

	ss := newSiteStat()

	g, _ := ParseRequestURI("gtemp.com")
	si := ss.GetVisitCnt(g)
	if !si.AsDirect() {
		t.Error("never visited site should be considered as direct")
	}
	if si.AsBlocked() || si.AsTempBlocked() {
		t.Error("never visited site should not be considered as blocked/temp blocked")
	}
	si.DirectVisit()
	gw, _ := ParseRequestURI("www.gtemp.com")
	sig := ss.GetVisitCnt(gw)
	// gtemp.com is not user specified, www.gtemp.com should get separate visitCnt
	if sig == si {
		t.Error("host should get separate visitCnt for not user specified domain")
	}

	b, _ := ParseRequestURI("www.btemp.com")
	ss.Vcnt[b.Host] = newVisitCnt(userCnt, 0)
	vc := ss.get(b.Host)
	if !vc.userSpecified() {
		t.Error("should be user specified")
	}
	if !vc.shouldNotSave() {
		t.Error("user specified should be dropped")
	}
	si = ss.GetVisitCnt(b)
	if !si.AlwaysDirect() {
		t.Errorf("%s should alwaysDirect\n", b.Host)
	}
	if si.AlwaysBlocked() {
		t.Errorf("%s should not alwaysBlocked\n", b.Host)
	}
	if si.OnceBlocked() {
		t.Errorf("%s should not onceBlocked\n", b.Host)
	}
	if !si.AsDirect() {
		t.Errorf("%s should use direct visit\n", b.Host)
	}

	tw, _ := ParseRequestURI("www.tblocked.com")
	ss.Vcnt[tw.Domain] = newVisitCnt(0, userCnt)
	si = ss.GetVisitCnt(tw)
	if !si.AsBlocked() {
		t.Errorf("%s should use blocked visit\n", tw.Host)
	}
	if si.AlwaysDirect() {
		t.Errorf("%s should not alwaysDirect\n", tw.Host)
	}
	if !si.AlwaysBlocked() {
		t.Errorf("%s should not alwaysBlocked\n", tw.Host)
	}
	if !si.OnceBlocked() {
		t.Errorf("%s should onceBlocked\n", tw.Host)
	}

	g1, _ := ParseRequestURI("www.shoulddirect.com")
	for i := 0; i < directDelta; i++ {
		si.DirectVisit()
	}
	si = ss.GetVisitCnt(g1)
	if !si.AsDirect() {
		t.Errorf("%s direct %d times, should use direct visit\n", g1.Host, directDelta+1)
	}
	if si.OnceBlocked() {
		t.Errorf("%s has not blocked visit, should not has once blocked\n", g1.Host)
	}
	si = ss.GetVisitCnt(g1)
	si.BlockedVisit()
	if !si.OnceBlocked() {
		t.Errorf("%s has one blocked visit, should has once blocked\n", g1.Host)
	}
}

func TestSiteStatConcurrent(t *testing.T) {
	origParent := parentProxy
	origConfig := config
	defer func() {
		parentProxy = origParent
		config = origConfig
	}()

	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("127.0.0.1:1080")}},
	}
	tmpDir := t.TempDir()
	config.dir = tmpDir
	statPath := tmpDir + "/stat"

	ss := newSiteStat()
	u1, _ := ParseRequestURI("http://a.example.com/")
	u2, _ := ParseRequestURI("http://b.example.com/")

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				vc1 := ss.GetVisitCnt(u1)
				vc1.DirectVisit()
				_ = vc1.AsDirect()
				vc2 := ss.GetVisitCnt(u2)
				if j%3 == 0 {
					ss.TempBlocked(u2)
				}
				vc2.BlockedVisit()
				_ = vc2.AsBlocked()
				_ = ss.GetDirectList()
				if id == 0 && j%5 == 0 {
					_ = ss.store(statPath)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestSiteStatPruneMemoryAndTimeoutSetEviction(t *testing.T) {
	origCap := maxDynamicSiteStatEntries
	defer func() { maxDynamicSiteStatEntries = origCap }()
	maxDynamicSiteStatEntries = 2

	ss := newSiteStat()
	now := time.Now()

	// 1. User-specified and active TempBlocked must NEVER be evicted
	userEntry := newVisitCntWithTime(userCnt, 0, now.Add(-30*24*time.Hour))
	ss.Vcnt["user-direct.com"] = userEntry

	tbEntry := newVisitCntWithTime(0, 1, now.Add(-30*24*time.Hour))
	tbEntry.blockedOn = now
	ss.Vcnt["temp-blocked.com"] = tbEntry
	ss.hasBlockedHost["temp-blocked.com"] = true

	// 2. Stale (>10d) and idle zero-count (>10m) entries must be evicted
	ss.Vcnt["stale.example.com"] = newVisitCntWithTime(1, 0, now.Add(-11*24*time.Hour))
	ss.Vcnt["empty-old.example.com"] = newVisitCntWithTime(0, 0, now.Add(-20*time.Minute))

	// 3. Three active dynamic entries -> cap=2 retains newest 2 and evicts oldest 1
	ss.Vcnt["dyn-oldest.example.com"] = newVisitCntWithTime(2, 0, now.Add(-5*time.Minute))
	ss.Vcnt["dyn-mid.example.com"] = newVisitCntWithTime(2, 0, now.Add(-2*time.Minute))
	ss.Vcnt["dyn-new.example.com"] = newVisitCntWithTime(2, 0, now.Add(-1*time.Minute))

	ss.pruneMemory(now)

	if ss.Vcnt["user-direct.com"] == nil || ss.Vcnt["temp-blocked.com"] == nil {
		t.Fatal("user-specified or active TempBlocked entry was unexpectedly evicted")
	}
	if ss.Vcnt["stale.example.com"] != nil || ss.Vcnt["empty-old.example.com"] != nil {
		t.Fatal("expected stale and empty expired entries to be pruned")
	}
	if ss.Vcnt["dyn-oldest.example.com"] != nil {
		t.Fatal("expected oldest dynamic entry exceeding cap to be evicted")
	}
	if ss.Vcnt["dyn-mid.example.com"] == nil || ss.Vcnt["dyn-new.example.com"] == nil {
		t.Fatal("expected newest 2 dynamic entries to be retained")
	}

	// TimeoutSet evicts expired keys proactively on add when threshold reached
	ts := NewTimeoutSet(20 * time.Millisecond)
	past := time.Now().Add(-time.Second)
	for i := 0; i < 130; i++ {
		ts.time[fmt.Sprintf("expired-%d", i)] = past
	}
	ts.add("fresh-key")
	if len(ts.time) != 1 || !ts.has("fresh-key") {
		t.Fatalf("expected TimeoutSet to prune 130 expired keys, got len=%d", len(ts.time))
	}
}

func TestRecoverGoroutine(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer recoverGoroutine("test-panic")
		panic("boom-in-worker")
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("recoverGoroutine did not exit cleanly")
	}
}

func TestSetSiteRuleRollbackAndReloadUserListsNonDestructive(t *testing.T) {
	origConfig := config
	origSS := siteStat
	origParent := parentProxy
	defer func() {
		config = origConfig
		siteStat = origSS
		parentProxy = origParent
	}()

	dir := t.TempDir()
	initConfig(dir + "/rc")
	config.DirectFile = dir + "/direct"
	config.BlockedFile = dir + "/blocked"
	if err := os.WriteFile(config.DirectFile, []byte("existing.cn\n"), 0644); err != nil {
		t.Fatalf("write direct: %v", err)
	}
	if err := os.WriteFile(config.BlockedFile, []byte(""), 0644); err != nil {
		t.Fatalf("write blocked: %v", err)
	}
	siteStat = newSiteStat()
	siteStat.ReloadUserLists()
	if vc := siteStat.get("existing.cn"); vc == nil || !vc.AlwaysDirect() {
		t.Fatal("expected initial ReloadUserLists to load existing.cn")
	}

	// Make BlockedFile an existing directory so writing it always fails
	blockedDir := dir + "/blocked-is-dir"
	if err := os.MkdirAll(blockedDir, 0755); err != nil {
		t.Fatalf("mkdir blocked-is-dir: %v", err)
	}
	config.BlockedFile = blockedDir

	// 1. SetSiteRule fails on second file -> DirectFile must be rolled back intact
	if _, err := SetSiteRule("new-rollback.cn", "direct"); err == nil {
		t.Fatal("expected SetSiteRule error when BlockedFile is a directory")
	}
	rawDirect, err := os.ReadFile(config.DirectFile)
	if err != nil {
		t.Fatalf("read direct after rollback: %v", err)
	}
	if string(rawDirect) != "existing.cn\n" {
		t.Fatalf("DirectFile was not rolled back! got %q", string(rawDirect))
	}

	// 2. ReloadUserLists aborts cleanly on unreadable file and keeps existing manual rule
	config.DirectFile = config.BlockedFile // also unreadable as file
	siteStat.ReloadUserLists()
	vc := siteStat.get("existing.cn")
	if vc == nil || !vc.AlwaysDirect() {
		t.Fatal("expected existing manual rule preserved when ReloadUserLists encounters read error")
	}

	// 3. AlwaysBlocked without default parent still yields routeProxyOnly (no silent direct fallback)
	parentProxy = &backupParentPool{}
	u, _ := ParseRequestURI("https://must-block-direct.example.com:443")
	dec := decideInitialRouteForURL(u, newVisitCnt(0, userCnt), false, "tcp")
	if dec.mode != routeProxyOnly || dec.reason != "always-blocked" {
		t.Fatalf("expected routeProxyOnly for AlwaysBlocked even with hasParent=false, got %+v", dec)
	}
}
