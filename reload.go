package main

import (
	"os"
	"time"
)

type fileStamp struct {
	exists  bool
	modTime time.Time
	size    int64
}

func statFileStamp(path string) fileStamp {
	if path == "" {
		return fileStamp{}
	}
	st, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{
		exists:  true,
		modTime: st.ModTime(),
		size:    st.Size(),
	}
}

func reloadRules() {
	siteStat.ReloadUserLists()
	ruleManager.ReloadLocal()
	updateDirectList()
	connPool.CloseAll()
	info.Println("reloaded direct/blocked domain rules")
}

func resetNetworkState() {
	parentProxy.resetFailures()
	namedParentProxies.resetFailures()
	connPool.CloseAll()
	info.Println("network recovered, reset parent proxy failure counts and idle pool")
}

// watchRuleFiles polls direct/blocked files and hot-reloads rules on change.
func watchRuleFiles(stop <-chan struct{}) {
	defer recoverGoroutine("watchRuleFiles")
	directStamp := statFileStamp(config.DirectFile)
	blockedStamp := statFileStamp(config.BlockedFile)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			curDirect := statFileStamp(config.DirectFile)
			curBlocked := statFileStamp(config.BlockedFile)
			if curDirect != directStamp || curBlocked != blockedStamp {
				directStamp = curDirect
				blockedStamp = curBlocked
				reloadRules()
			}
		case <-stop:
			return
		}
	}
}
