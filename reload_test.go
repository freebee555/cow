package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReloadUserLists(t *testing.T) {
	origSS := siteStat
	origConfig := config
	origParent := parentProxy
	defer func() {
		siteStat = origSS
		config = origConfig
		parentProxy = origParent
		updateDirectList()
	}()

	parentProxy = &backupParentPool{
		parent: []ParentWithFail{{ParentProxy: newSocksParent("127.0.0.1:1080")}},
	}

	tmpDir := t.TempDir()
	directFile := filepath.Join(tmpDir, "direct")
	blockedFile := filepath.Join(tmpDir, "blocked")

	if err := os.WriteFile(directFile, []byte("customdirect.cn\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blockedFile, []byte("customblocked.org\n"), 0644); err != nil {
		t.Fatal(err)
	}

	initConfig(filepath.Join(tmpDir, "rc"))
	config.DirectFile = directFile
	config.BlockedFile = blockedFile

	siteStat = newSiteStat()
	siteStat.load("")

	// Simulate learned dynamic site that must survive rule reload.
	learnedURL, _ := ParseRequestURI("https://learned.example.net/")
	learnedVC := siteStat.GetVisitCnt(learnedURL)
	learnedVC.DirectVisit()
	learnedVC.DirectVisit()

	if vc := siteStat.GetVisitCnt(&URL{Host: "customdirect.cn", Domain: "customdirect.cn"}); !vc.AlwaysDirect() {
		t.Fatal("customdirect.cn should be AlwaysDirect initially")
	}
	if vc := siteStat.GetVisitCnt(&URL{Host: "customblocked.org", Domain: "customblocked.org"}); !vc.AlwaysBlocked() {
		t.Fatal("customblocked.org should be AlwaysBlocked initially")
	}

	// Modify user rule files and reload.
	if err := os.WriteFile(directFile, []byte("newdirect.cn\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blockedFile, []byte("sub.newblocked.org\n"), 0644); err != nil {
		t.Fatal(err)
	}
	reloadRules()

	// Learned stats preserved.
	if got := siteStat.get("learned.example.net"); got == nil || got.Direct != 2 {
		t.Fatalf("learned visit count lost across reload: %+v", got)
	}
	// Old customdirect.cn removed.
	if got := siteStat.get("customdirect.cn"); got != nil {
		t.Fatalf("old user direct rule should be removed, got %+v", got)
	}
	// New rules active.
	if vc := siteStat.GetVisitCnt(&URL{Host: "newdirect.cn", Domain: "newdirect.cn"}); !vc.AlwaysDirect() {
		t.Fatal("newdirect.cn should be AlwaysDirect after reload")
	}
	if vc := siteStat.GetVisitCnt(&URL{Host: "sub.newblocked.org", Domain: "newblocked.org"}); !vc.AlwaysBlocked() {
		t.Fatal("sub.newblocked.org should be AlwaysBlocked after reload")
	}
	if !strings.Contains(getDirectList(), `"newdirect.cn"`) {
		t.Fatalf("PAC direct list missing newdirect.cn after reload")
	}
}

func TestEstimateTargetAndNetworkBad(t *testing.T) {
	req1 := string(buildEstimateReq("connect.rom.miui.com/generate_204"))
	if !strings.HasPrefix(req1, "GET /generate_204 HTTP/1.1\r\nHost: connect.rom.miui.com\r\n") {
		t.Fatalf("unexpected 204 probe request: %q", req1)
	}

	req2 := string(buildEstimateReq("example.com"))
	if !strings.HasPrefix(req2, "GET / HTTP/1.1\r\nHost: example.com\r\n") {
		t.Fatalf("unexpected bare host probe request: %q", req2)
	}

	origFail := estimateFailCnt.Load()
	defer estimateFailCnt.Store(origFail)

	estimateFailCnt.Store(0)
	if networkBad() {
		t.Fatal("networkBad should be false at 0 failures")
	}
	estimateFailCnt.Store(1)
	if networkBad() {
		t.Fatal("networkBad should be false on single transient failure")
	}
	estimateFailCnt.Store(2)
	if !networkBad() {
		t.Fatal("networkBad should be true after >=2 consecutive failures")
	}
}
