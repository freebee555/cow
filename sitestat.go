package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// VisitCnt and SiteStat are used to track how many times a site is visited.
// With this information: COW knows which sites are frequently visited, and
// judging whether a site is blocked or not is more reliable.

const (
	directDelta  = 5
	blockedDelta = 5
	maxCnt       = 100
	userCnt      = -1 // this represents user specified host or domain
)

type siteVisitMethod int

// minus operation on visit count may get negative value, so use signed int
type vcntint int8

type Date time.Time

const dateLayout = "2006-01-02"

func (d Date) MarshalJSON() ([]byte, error) {
	return []byte("\"" + time.Time(d).Format(dateLayout) + "\""), nil
}

func (d *Date) UnmarshalJSON(input []byte) error {
	if len(input) != len(dateLayout)+2 {
		return fmt.Errorf("unmarshaling date: invalid input %s", string(input))
	}
	input = input[1 : len(dateLayout)+1]
	t, err := time.Parse(dateLayout, string(input))
	*d = Date(t)
	return err
}

type VisitCnt struct {
	mu        sync.RWMutex
	Direct    vcntint   `json:"direct"`
	Blocked   vcntint   `json:"block"`
	Recent    Date      `json:"recent"`
	rUpdated  bool      // whether Recent is updated, we only need date precision
	blockedOn time.Time // when is the site last blocked
}

func newVisitCnt(direct, blocked vcntint) *VisitCnt {
	return &VisitCnt{
		Direct:   direct,
		Blocked:  blocked,
		Recent:   Date(time.Now()),
		rUpdated: true,
	}
}

func newVisitCntWithTime(direct, blocked vcntint, t time.Time) *VisitCnt {
	return &VisitCnt{
		Direct:   direct,
		Blocked:  blocked,
		Recent:   Date(t),
		rUpdated: true,
	}
}

func (vc *VisitCnt) isUserSpecifiedLocked() bool {
	return vc.Blocked == userCnt || vc.Direct == userCnt
}

func (vc *VisitCnt) userSpecified() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.isUserSpecifiedLocked()
}

const siteStaleThreshold = 10 * 24 * time.Hour

func (vc *VisitCnt) isStaleLocked() bool {
	return time.Since(time.Time(vc.Recent)) > siteStaleThreshold
}

func (vc *VisitCnt) isStale() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.isStaleLocked()
}

// shouldNotSave returns true if the a VisitCnt is not visited for a long time
// (several days) or is specified by user.
func (vc *VisitCnt) shouldNotSave() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.isUserSpecifiedLocked() || vc.isStaleLocked() || (vc.Blocked == 0 && vc.Direct == 0)
}

func (vc *VisitCnt) snapshot() *VisitCnt {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return &VisitCnt{
		Direct:    vc.Direct,
		Blocked:   vc.Blocked,
		Recent:    vc.Recent,
		rUpdated:  vc.rUpdated,
		blockedOn: vc.blockedOn,
	}
}

const tmpBlockedTimeout = 2 * time.Minute

func (vc *VisitCnt) asTempBlockedLocked() bool {
	return time.Since(vc.blockedOn) < tmpBlockedTimeout
}

func (vc *VisitCnt) AsTempBlocked() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.asTempBlockedLocked()
}

func (vc *VisitCnt) AsDirect() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return (vc.Blocked == 0) || (vc.Direct-vc.Blocked >= directDelta) || (vc.Direct == userCnt)
}

// IsConfirmedDirect reports whether the site is user-marked direct or has
// accumulated enough clean direct visits to skip staggered parent-proxy racing.
func (vc *VisitCnt) IsConfirmedDirect() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.Direct == userCnt || (vc.Blocked == 0 && vc.Direct >= directDelta)
}

func (vc *VisitCnt) AsBlocked() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	if vc.Blocked == userCnt || vc.asTempBlockedLocked() {
		return true
	}
	// add some randomness to fix mistake
	delta := vc.Blocked - vc.Direct
	return delta >= blockedDelta && rand.Intn(int(delta)) != 0
}

func (vc *VisitCnt) AlwaysDirect() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.Direct == userCnt
}

func (vc *VisitCnt) AlwaysBlocked() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.Blocked == userCnt
}

func (vc *VisitCnt) OnceBlocked() bool {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.Blocked > 0 || vc.Blocked == userCnt || vc.asTempBlockedLocked()
}

func (vc *VisitCnt) tempBlocked() {
	vc.mu.Lock()
	vc.blockedOn = time.Now()
	vc.mu.Unlock()
}

// visitLocked updates visit cnt; caller must hold vc.mu.Lock().
func (vc *VisitCnt) visitLocked(inc *vcntint) {
	if *inc < maxCnt {
		*inc++
	}
	if *inc > maxCnt || *inc < 0 {
		*inc = maxCnt
	}

	if !vc.rUpdated {
		vc.rUpdated = true
		vc.Recent = Date(time.Now())
	}
}

func (vc *VisitCnt) DirectVisit() {
	if networkBad() {
		return
	}
	vc.mu.Lock()
	defer vc.mu.Unlock()
	if vc.isUserSpecifiedLocked() {
		return
	}
	// one successful direct visit probably means the site is not actually blocked
	vc.visitLocked(&vc.Direct)
	vc.Blocked = 0
}

func (vc *VisitCnt) BlockedVisit() {
	if networkBad() {
		return
	}
	vc.mu.Lock()
	defer vc.mu.Unlock()
	if vc.isUserSpecifiedLocked() {
		return
	}
	// When a site changes from direct to blocked by GFW, COW should learn
	// this quickly and remove it from the PAC ASAP.
	vc.visitLocked(&vc.Blocked)
	vc.Direct = 0
}

type SiteStat struct {
	Update Date                 `json:"update"`
	Vcnt   map[string]*VisitCnt `json:"site_info"` // Vcnt uses host as key
	vcLock sync.RWMutex

	// Whether a domain has blocked host. Used to avoid considering a domain as
	// direct though it has blocked hosts.
	hasBlockedHost map[string]bool
	hbhLock        sync.RWMutex
}

func newSiteStat() *SiteStat {
	return &SiteStat{
		Vcnt:           map[string]*VisitCnt{},
		hasBlockedHost: map[string]bool{},
	}
}

func (ss *SiteStat) get(s string) *VisitCnt {
	ss.vcLock.RLock()
	vcnt, ok := ss.Vcnt[s]
	ss.vcLock.RUnlock()
	if ok {
		return vcnt
	}
	return nil
}

func (ss *SiteStat) create(s string) *VisitCnt {
	ss.vcLock.Lock()
	defer ss.vcLock.Unlock()
	if existing, ok := ss.Vcnt[s]; ok {
		return existing
	}
	vcnt := newVisitCnt(0, 0)
	ss.Vcnt[s] = vcnt
	return vcnt
}

func (ss *SiteStat) TempBlocked(url *URL) {
	debug.Printf("%s temp blocked\n", url.Host)

	vcnt := ss.get(url.Host)
	if vcnt == nil {
		vcnt = ss.GetVisitCnt(url)
	}
	if vcnt.AlwaysDirect() {
		return
	}
	vcnt.tempBlocked()

	if url.Domain != "" {
		ss.hbhLock.RLock()
		t := ss.hasBlockedHost[url.Domain]
		ss.hbhLock.RUnlock()
		if !t {
			ss.hbhLock.Lock()
			ss.hasBlockedHost[url.Domain] = true
			ss.hbhLock.Unlock()
		}
	}
}

var alwaysDirectVisitCnt = newVisitCnt(userCnt, 0)

func (ss *SiteStat) GetVisitCnt(url *URL) (vcnt *VisitCnt) {
	if parentProxy.empty() { // no way to retry, so always visit directly
		return alwaysDirectVisitCnt
	}
	if url.Domain == "" { // simple host or private ip
		return alwaysDirectVisitCnt
	}
	if vcnt = ss.get(url.Host); vcnt != nil {
		return
	}
	if len(url.Domain) != len(url.Host) {
		if dmcnt := ss.get(url.Domain); dmcnt != nil && dmcnt.userSpecified() {
			return dmcnt
		}
	}
	return ss.create(url.Host)
}

func (ss *SiteStat) store(statPath string) (err error) {
	now := time.Now()
	savedSS := newSiteStat()

	ss.vcLock.Lock()
	if ss.Update == Date(zeroTime) {
		ss.Update = Date(now)
	}
	keepStale := time.Since(time.Time(ss.Update)) > siteStaleThreshold
	if keepStale {
		nextUpdate := time.Time(ss.Update).Add(siteStaleThreshold / 2)
		if nextUpdate.After(now) {
			nextUpdate = now
		}
		ss.Update = Date(nextUpdate)
		savedSS.Update = ss.Update
	} else {
		savedSS.Update = Date(now)
	}
	for site, vcnt := range ss.Vcnt {
		if !keepStale && vcnt.shouldNotSave() {
			continue
		}
		savedSS.Vcnt[site] = vcnt.snapshot()
	}
	ss.vcLock.Unlock()

	b, err := json.MarshalIndent(savedSS, "", "\t")
	if err != nil {
		errl.Println("Error marshalling site stat:", err)
		panic("internal error: error marshalling site")
	}

	// Store stat into temp file first and then rename.
	// Create tmp file inside statPath's directory to avoid cross-FS rename.
	f, err := os.CreateTemp(filepath.Dir(statPath), "stat")
	if err != nil {
		errl.Println("create tmp file to store stat", err)
		return
	}
	tmpName := f.Name()
	if _, err = f.Write(b); err != nil {
		errl.Println("Error writing stat file:", err)
		f.Close()
		os.Remove(tmpName)
		return
	}
	f.Close()

	// Windows doesn't allow rename over existing file.
	os.Remove(statPath + ".bak")
	os.Rename(statPath, statPath+".bak")
	if err = os.Rename(tmpName, statPath); err != nil {
		errl.Println("rename new stat file", err)
		os.Remove(tmpName)
		return
	}
	return
}

func (ss *SiteStat) loadList(lst []string, direct, blocked vcntint) {
	for _, d := range lst {
		ss.Vcnt[d] = newVisitCntWithTime(direct, blocked, zeroTime)
	}
}

func (ss *SiteStat) loadBuiltinList() {
	ss.loadList(blockedDomainList, 0, userCnt)
	ss.loadList(directDomainList, userCnt, 0)
}

func (ss *SiteStat) loadUserList() {
	if directList, err := loadSiteList(config.DirectFile); err == nil {
		ss.loadList(directList, userCnt, 0)
	}
	if blockedList, err := loadSiteList(config.BlockedFile); err == nil {
		ss.loadList(blockedList, 0, userCnt)
	}
}

// Filter sites covered by user specified domains, also filter out stale sites.
func (ss *SiteStat) filterSites() {
	var removeSites []string

	ss.vcLock.RLock()
	for site, vcnt := range ss.Vcnt {
		if vcnt.userSpecified() {
			continue
		}
		if vcnt.isStale() {
			removeSites = append(removeSites, site)
			continue
		}
		domain := host2Domain(site)
		if domain != site {
			if dmcnt, ok := ss.Vcnt[domain]; ok && dmcnt.userSpecified() {
				removeSites = append(removeSites, site)
			}
		}
	}
	ss.vcLock.RUnlock()

	if len(removeSites) == 0 {
		return
	}
	ss.vcLock.Lock()
	for _, site := range removeSites {
		delete(ss.Vcnt, site)
	}
	ss.vcLock.Unlock()
}

func (ss *SiteStat) load(file string) (err error) {
	defer func() {
		ss.vcLock.Lock()
		// load builtin list first, so user list can override builtin
		ss.loadBuiltinList()
		ss.loadUserList()
		ss.vcLock.Unlock()
		ss.filterSites()
		ss.vcLock.RLock()
		ss.hbhLock.Lock()
		for host, vcnt := range ss.Vcnt {
			if vcnt.OnceBlocked() {
				ss.hasBlockedHost[host2Domain(host)] = true
			}
		}
		ss.hbhLock.Unlock()
		ss.vcLock.RUnlock()
	}()
	if file == "" {
		return
	}
	if err = isFileExists(file); err != nil {
		if !os.IsNotExist(err) {
			errl.Println("Error loading stat:", err)
		}
		return
	}
	f, err := os.Open(file)
	if err != nil {
		errl.Printf("Error opening site stat %s: %v\n", file, err)
		return
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		errl.Println("Error reading site stat:", err)
		return
	}
	if err = json.Unmarshal(b, ss); err != nil {
		errl.Println("Error decoding site stat:", err)
		return
	}
	return
}

func (ss *SiteStat) GetDirectList() []string {
	lst := make([]string, 0)
	ss.vcLock.RLock()
	ss.hbhLock.RLock()
	for site, vc := range ss.Vcnt {
		if ss.hasBlockedHost[host2Domain(site)] {
			continue
		}
		if vc.AsDirect() {
			lst = append(lst, site)
		}
	}
	ss.hbhLock.RUnlock()
	ss.vcLock.RUnlock()
	return lst
}

// ReloadUserLists reloads builtin and user direct/blocked lists while
// preserving dynamically learned visit counts for non-user sites.
func (ss *SiteStat) ReloadUserLists() {
	ss.vcLock.Lock()
	for site, vc := range ss.Vcnt {
		if vc.userSpecified() {
			delete(ss.Vcnt, site)
		}
	}
	ss.loadBuiltinList()
	ss.loadUserList()
	ss.vcLock.Unlock()

	ss.filterSites()

	ss.vcLock.RLock()
	ss.hbhLock.Lock()
	ss.hasBlockedHost = make(map[string]bool)
	for host, vcnt := range ss.Vcnt {
		if vcnt.OnceBlocked() {
			ss.hasBlockedHost[host2Domain(host)] = true
		}
	}
	ss.hbhLock.Unlock()
	ss.vcLock.RUnlock()
}

var siteStat = newSiteStat()

func initSiteStat() {
	err := siteStat.load(config.StatFile)
	if err != nil {
		siteStat = newSiteStat()
		err = siteStat.load(config.StatFile + ".bak")
		if err != nil {
			siteStat = newSiteStat()
			siteStat.load("") // load default site list
		}
	}

	// Dump site stat while running, so we don't always need to close cow to
	// get updated stat.
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				storeSiteStat(siteStatCont)
			case <-quit:
				return
			}
		}
	}()
}

const (
	siteStatExit = iota
	siteStatCont
)

// Lock ensures only one goroutine calling store.
// siteStatFini ensures no more calls after going to exit.
var storeLock sync.Mutex
var siteStatFini bool

func storeSiteStat(cont byte) {
	storeLock.Lock()
	defer storeLock.Unlock()

	if siteStatFini {
		return
	}
	siteStat.store(config.StatFile)
	if cont == siteStatExit {
		siteStatFini = true
	}
}

func loadSiteList(fpath string) (lst []string, err error) {
	if fpath == "" {
		return
	}
	if err = isFileExists(fpath); err != nil {
		if !os.IsNotExist(err) {
			info.Printf("Error loading domaint list: %v\n", err)
		}
		return
	}
	f, err := os.Open(fpath)
	if err != nil {
		errl.Println("Error opening domain list:", err)
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	lst = make([]string, 0)
	for scanner.Scan() {
		site := strings.TrimSpace(scanner.Text())
		if site == "" {
			continue
		}
		lst = append(lst, site)
	}
	if scanner.Err() != nil {
		errl.Printf("Error reading domain list %s: %v\n", fpath, scanner.Err())
	}
	return lst, scanner.Err()
}
