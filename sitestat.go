package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"sort"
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

const emptySiteEntryTTL = 10 * time.Minute

var maxDynamicSiteStatEntries = 50000

// shouldEvictFromMemLocked reports whether an entry can be reclaimed from memory;
// caller must hold vc.mu.RLock().
func (vc *VisitCnt) shouldEvictFromMemLocked(now time.Time) bool {
	if vc.isUserSpecifiedLocked() || vc.asTempBlockedLocked() {
		return false
	}
	recent := time.Time(vc.Recent)
	if now.Sub(recent) > siteStaleThreshold {
		return true
	}
	return vc.Blocked == 0 && vc.Direct == 0 && now.Sub(recent) > emptySiteEntryTTL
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

// PeekVisitCnt returns existing VisitCnt for url (including user domain match)
// without inserting a new entry into Vcnt. Used by read-only diagnostics.
func (ss *SiteStat) PeekVisitCnt(url *URL) *VisitCnt {
	if parentProxy.empty() || url == nil || url.Domain == "" {
		return alwaysDirectVisitCnt
	}
	if vcnt := ss.get(url.Host); vcnt != nil {
		return vcnt
	}
	if len(url.Domain) != len(url.Host) {
		if dmcnt := ss.get(url.Domain); dmcnt != nil && dmcnt.userSpecified() {
			return dmcnt
		}
	}
	return newVisitCnt(0, 0)
}

func describeVisitCnt(vc *VisitCnt, now time.Time) string {
	if vc == nil || vc == alwaysDirectVisitCnt {
		if parentProxy.empty() {
			return "no-parent (always-direct)"
		}
		return "local/direct (always-direct)"
	}
	vc.mu.RLock()
	d := vc.Direct
	b := vc.Blocked
	blockedOn := vc.blockedOn
	vc.mu.RUnlock()

	switch {
	case d == userCnt:
		return "user-direct"
	case b == userCnt:
		return "user-blocked"
	case !blockedOn.IsZero():
		if rem := tmpBlockedTimeout - now.Sub(blockedOn); rem > 0 {
			return fmt.Sprintf("temp-blocked (%ds remaining)", int(rem.Seconds())+1)
		}
	}
	if d == 0 && b == 0 {
		return "unknown (no history)"
	}
	if d >= b {
		return fmt.Sprintf("learned-direct (direct=%d, blocked=%d)", d, b)
	}
	return fmt.Sprintf("learned-blocked (direct=%d, blocked=%d)", d, b)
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

	if !keepStale {
		ss.pruneMemory(now)
	}

	b, err := json.MarshalIndent(savedSS, "", "\t")
	if err != nil {
		errl.Println("Error marshalling site stat:", err)
		return err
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

func (ss *SiteStat) pruneMemory(now time.Time) {
	type dynamicEntry struct {
		site   string
		recent time.Time
	}
	removed := false

	ss.vcLock.Lock()
	var dynamic []dynamicEntry
	for site, vc := range ss.Vcnt {
		vc.mu.RLock()
		evict := vc.shouldEvictFromMemLocked(now)
		isUser := vc.isUserSpecifiedLocked()
		tempBlocked := vc.asTempBlockedLocked()
		recent := time.Time(vc.Recent)
		vc.mu.RUnlock()

		if evict {
			delete(ss.Vcnt, site)
			removed = true
			continue
		}
		if !isUser && !tempBlocked {
			dynamic = append(dynamic, dynamicEntry{site: site, recent: recent})
		}
	}
	limit := maxDynamicSiteStatEntries
	if limit > 0 && len(dynamic) > limit {
		sort.Slice(dynamic, func(i, j int) bool {
			return dynamic[i].recent.Before(dynamic[j].recent)
		})
		excess := len(dynamic) - limit
		for i := 0; i < excess; i++ {
			delete(ss.Vcnt, dynamic[i].site)
			removed = true
		}
	}
	if removed {
		ss.hbhLock.Lock()
		ss.hasBlockedHost = make(map[string]bool)
		for host, vc := range ss.Vcnt {
			if vc.OnceBlocked() {
				ss.hasBlockedHost[host2Domain(host)] = true
			}
		}
		ss.hbhLock.Unlock()
	}
	ss.vcLock.Unlock()
}

func readUserSiteLists() ([]string, []string, error) {
	directList, err := loadSiteList(config.DirectFile)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	blockedList, err := loadSiteList(config.BlockedFile)
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	return directList, blockedList, nil
}

// ReloadUserLists reloads builtin and user direct/blocked lists while
// preserving dynamically learned visit counts for non-user sites.
func (ss *SiteStat) ReloadUserLists() {
	directList, blockedList, err := readUserSiteLists()
	if err != nil {
		errl.Printf("aborting ReloadUserLists, preserving existing manual rules: %v\n", err)
		return
	}

	ss.vcLock.Lock()
	for site, vc := range ss.Vcnt {
		if vc.userSpecified() {
			delete(ss.Vcnt, site)
		}
	}
	ss.loadBuiltinList()
	ss.loadList(directList, userCnt, 0)
	ss.loadList(blockedList, 0, userCnt)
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
		defer recoverGoroutine("initSiteStat")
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
		if site == "" || strings.HasPrefix(site, "#") {
			continue
		}
		lst = append(lst, site)
	}
	if scanner.Err() != nil {
		errl.Printf("Error reading domain list %s: %v\n", fpath, scanner.Err())
	}
	return lst, scanner.Err()
}

var ruleFileMu sync.Mutex

type TempBlockedEntry struct {
	Host         string `json:"host"`
	Domain       string `json:"domain"`
	RemainingSec int    `json:"remainingSec"`
}

type StatsSummary struct {
	TotalHosts     int `json:"totalHosts"`
	UserDirect     int `json:"userDirect"`
	UserBlocked    int `json:"userBlocked"`
	LearnedDirect  int `json:"learnedDirect"`
	LearnedBlocked int `json:"learnedBlocked"`
	TempBlocked    int `json:"tempBlocked"`
}

func (ss *SiteStat) GetTempBlockedList() []TempBlockedEntry {
	now := time.Now()
	var res []TempBlockedEntry

	ss.vcLock.RLock()
	for host, vc := range ss.Vcnt {
		vc.mu.RLock()
		blockedOn := vc.blockedOn
		vc.mu.RUnlock()
		if blockedOn.IsZero() {
			continue
		}
		rem := tmpBlockedTimeout - now.Sub(blockedOn)
		if rem > 0 {
			res = append(res, TempBlockedEntry{
				Host:         host,
				Domain:       host2Domain(host),
				RemainingSec: int(rem.Seconds()) + 1,
			})
		}
	}
	ss.vcLock.RUnlock()

	sort.Slice(res, func(i, j int) bool {
		return res[i].Host < res[j].Host
	})
	return res
}

func (ss *SiteStat) ClearTempBlocked(host string) {
	ss.vcLock.RLock()
	if host != "" {
		if vc, ok := ss.Vcnt[host]; ok {
			vc.mu.Lock()
			vc.blockedOn = zeroTime
			vc.mu.Unlock()
		}
	} else {
		for _, vc := range ss.Vcnt {
			vc.mu.Lock()
			vc.blockedOn = zeroTime
			vc.mu.Unlock()
		}
	}
	ss.vcLock.RUnlock()

	ss.vcLock.RLock()
	ss.hbhLock.Lock()
	ss.hasBlockedHost = make(map[string]bool)
	for h, vc := range ss.Vcnt {
		if vc.OnceBlocked() {
			ss.hasBlockedHost[host2Domain(h)] = true
		}
	}
	ss.hbhLock.Unlock()
	ss.vcLock.RUnlock()
}

func (ss *SiteStat) GetStatsSummary() StatsSummary {
	var s StatsSummary
	ss.vcLock.RLock()
	s.TotalHosts = len(ss.Vcnt)
	for _, vc := range ss.Vcnt {
		vc.mu.RLock()
		switch {
		case vc.Direct == userCnt:
			s.UserDirect++
		case vc.Blocked == userCnt:
			s.UserBlocked++
		case vc.Direct > vc.Blocked:
			s.LearnedDirect++
		case vc.Blocked > 0:
			s.LearnedBlocked++
		}
		if !vc.blockedOn.IsZero() && time.Since(vc.blockedOn) < tmpBlockedTimeout {
			s.TempBlocked++
		}
		vc.mu.RUnlock()
	}
	ss.vcLock.RUnlock()
	return s
}

func normalizeRuleSite(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty domain or host")
	}
	if idx := strings.Index(s, "://"); idx != -1 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx != -1 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || strings.ContainsAny(s, " \t\r\n") || strings.HasPrefix(s, "#") {
		return "", fmt.Errorf("invalid domain or host %q", raw)
	}
	return s, nil
}

func readFileLines(fpath string) ([]string, bool, error) {
	if fpath == "" {
		return nil, false, nil
	}
	data, err := os.ReadFile(fpath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	raw := strings.ReplaceAll(string(data), "\r\n", "\n")
	raw = strings.TrimSuffix(raw, "\n")
	if raw == "" {
		return nil, true, nil
	}
	return strings.Split(raw, "\n"), true, nil
}

func writeFileBytesAtomic(fpath string, data []byte) error {
	if fpath == "" {
		return nil
	}
	dir := filepath.Dir(fpath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".cowrule-*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmpName)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	hadOrig := false
	if _, err := os.Stat(fpath); err == nil {
		hadOrig = true
	}
	bakPath := fpath + ".bak"
	os.Remove(bakPath)
	if hadOrig {
		if err := os.Rename(fpath, bakPath); err != nil {
			os.Remove(tmpName)
			return err
		}
	}
	if err := os.Rename(tmpName, fpath); err != nil {
		os.Remove(tmpName)
		if hadOrig {
			_ = os.Rename(bakPath, fpath)
		}
		return err
	}
	return nil
}

func writeLinesAtomic(fpath string, lines []string) error {
	if fpath == "" {
		return nil
	}
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line)
		b.WriteString(newLine)
	}
	return writeFileBytesAtomic(fpath, []byte(b.String()))
}

func updateRuleFile(fpath, site string, add bool) error {
	if fpath == "" {
		return nil
	}
	lines, existed, err := readFileLines(fpath)
	if err != nil {
		return err
	}
	filtered := make([]string, 0, len(lines)+1)
	changed := false
	for _, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), site) {
			changed = true
			continue
		}
		filtered = append(filtered, line)
	}
	if add {
		filtered = append(filtered, site)
		changed = true
	}
	if !changed && !existed {
		return nil
	}
	return writeLinesAtomic(fpath, filtered)
}

// SetSiteRule persists a domain override ("direct", "blocked", or "reset")
// to direct/blocked files and reloads in-memory routing + PAC immediately.
func SetSiteRule(rawSite, action string) (string, error) {
	site, err := normalizeRuleSite(rawSite)
	if err != nil {
		return "", err
	}
	switch action {
	case "direct", "blocked", "reset":
	default:
		return "", fmt.Errorf("invalid rule action %q", action)
	}

	ruleFileMu.Lock()
	defer ruleFileMu.Unlock()

	var directOrig []byte
	var directExisted bool
	if config.DirectFile != "" {
		if data, rerr := os.ReadFile(config.DirectFile); rerr == nil {
			directOrig = data
			directExisted = true
		} else if !os.IsNotExist(rerr) {
			return "", rerr
		}
	}

	if err := updateRuleFile(config.DirectFile, site, action == "direct"); err != nil {
		return "", err
	}
	if err := updateRuleFile(config.BlockedFile, site, action == "blocked"); err != nil {
		if config.DirectFile != "" {
			if directExisted {
				_ = writeFileBytesAtomic(config.DirectFile, directOrig)
			} else {
				_ = os.Remove(config.DirectFile)
			}
		}
		return "", err
	}

	if action == "reset" {
		siteStat.vcLock.Lock()
		delete(siteStat.Vcnt, site)
		siteStat.vcLock.Unlock()
	}

	reloadRules()
	return site, nil
}

func getUserRuleLists() (directList, blockedList []string) {
	ruleFileMu.Lock()
	defer ruleFileMu.Unlock()

	if lst, err := loadSiteList(config.DirectFile); err == nil {
		for _, item := range lst {
			if !strings.HasPrefix(item, "#") {
				directList = append(directList, item)
			}
		}
	}
	if lst, err := loadSiteList(config.BlockedFile); err == nil {
		for _, item := range lst {
			if !strings.HasPrefix(item, "#") {
				blockedList = append(blockedList, item)
			}
		}
	}
	if directList == nil {
		directList = []string{}
	}
	if blockedList == nil {
		blockedList = []string{}
	}
	return directList, blockedList
}
