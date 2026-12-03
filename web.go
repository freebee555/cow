package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed web_ui.html
var webUIHTML []byte

var processStartTime = time.Now()

type webStatusResponse struct {
	Version         string                 `json:"version"`
	UptimeSec       int64                  `json:"uptimeSec"`
	ListenAddrs     []string               `json:"listenAddrs"`
	AlwaysProxy     bool                   `json:"alwaysProxy"`
	RaceDelay       string                 `json:"raceDelay"`
	DialTimeout     string                 `json:"dialTimeout"`
	ReadTimeout     string                 `json:"readTimeout"`
	NetworkBad      bool                   `json:"networkBad"`
	EstimateTarget  string                 `json:"estimateTarget"`
	EstimateFailCnt int32                  `json:"estimateFailCnt"`
	ActiveClients   int32                  `json:"activeClients"`
	Parents         []ParentStatus         `json:"parents"`
	TempBlocked     []TempBlockedEntry     `json:"tempBlocked"`
	UserDirect      []string               `json:"userDirect"`
	UserBlocked     []string               `json:"userBlocked"`
	RuleSets        []RuleSetStatus        `json:"ruleSets"`
	StatsSummary    StatsSummary           `json:"statsSummary"`
	Traffic         TrafficSnapshot        `json:"traffic"`
	Runtime         RuntimeMetricsSnapshot `json:"runtime"`
	Faults          []FaultEntry           `json:"faults"`
	ConfigFiles     map[string]string      `json:"configFiles"`
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func requirePOSTAndCSRF(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return false
	}
	if r.Header.Get("X-COW-CSRF") != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "missing X-COW-CSRF header"})
		return false
	}
	return true
}

func webAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if config.WebAuth != "" {
			parts := strings.SplitN(config.WebAuth, ":", 2)
			u, p, ok := r.BasicAuth()
			if !ok || len(parts) != 2 ||
				subtle.ConstantTimeCompare([]byte(u), []byte(parts[0])) != 1 ||
				subtle.ConstantTimeCompare([]byte(p), []byte(parts[1])) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="COW Dashboard"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if auth.required {
			clientIP := r.RemoteAddr
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				clientIP = host
			}
			if !authIP(clientIP) {
				u, p, ok := r.BasicAuth()
				if !ok || !authUserPasswdRaw(u, p, nil, nil) {
					w.Header().Set("WWW-Authenticate", `Basic realm="COW Dashboard"`)
					http.Error(w, "Unauthorized", http.StatusUnauthorized)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func buildWebStatus() webStatusResponse {
	var listens []string
	for _, lp := range listenProxy {
		switch p := lp.(type) {
		case *httpProxy:
			listens = append(listens, "http://"+p.Addr())
		case *socksProxy:
			listens = append(listens, "socks5://"+p.Addr())
		case *mixedProxy:
			listens = append(listens, "mixed://"+p.Addr())
		case *tproxyProxy:
			listens = append(listens, "tproxy://"+p.Addr())
		default:
			listens = append(listens, p.Addr())
		}
	}

	var parents []ParentStatus
	if bp, ok := parentProxy.(*backupParentPool); ok {
		parents = bp.statuses()
	}
	parents = append(parents, namedParentProxies.statuses()...)
	if parents == nil {
		parents = []ParentStatus{}
	}

	tempBlocked := siteStat.GetTempBlockedList()
	if tempBlocked == nil {
		tempBlocked = []TempBlockedEntry{}
	}
	userDirect, userBlocked := getUserRuleLists()

	return webStatusResponse{
		Version:         version,
		UptimeSec:       int64(time.Since(processStartTime).Seconds()),
		ListenAddrs:     listens,
		AlwaysProxy:     config.AlwaysProxy,
		RaceDelay:       config.RaceDelay.String(),
		DialTimeout:     getDialTimeout().String(),
		ReadTimeout:     getReadTimeout().String(),
		NetworkBad:      networkBad(),
		EstimateTarget:  config.EstimateTarget,
		EstimateFailCnt: estimateFailCnt.Load(),
		ActiveClients:   getCliCnt(),
		Parents:         parents,
		TempBlocked:     tempBlocked,
		UserDirect:      userDirect,
		UserBlocked:     userBlocked,
		RuleSets:        ruleManager.Statuses(),
		StatsSummary:    siteStat.GetStatsSummary(),
		Traffic:         trafficStats.Snapshot(),
		Runtime:         runtimeHealth.Snapshot(),
		Faults:          faultStore.List(""),
		ConfigFiles: map[string]string{
			"rcFile":      config.RcFile,
			"directFile":  config.DirectFile,
			"blockedFile": config.BlockedFile,
			"statFile":    config.StatFile,
			"faultFile":   config.FaultFile,
		},
	}
}

func newWebHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(webUIHTML)
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, buildWebStatus())
	})

	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		q := r.URL.Query().Get("q")
		act := r.URL.Query().Get("action")
		writeJSON(w, http.StatusOK, map[string]any{
			"events": routeEvents.List(q, act),
		})
	})

	mux.HandleFunc("/api/rule", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		var req struct {
			Site   string `json:"site"`
			Action string `json:"action"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		site, err := SetSiteRule(req.Site, req.Action)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"site":   site,
			"action": req.Action,
		})
	})

	mux.HandleFunc("/api/parent/prefer", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		var req struct {
			Index int `json:"index"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		bp, ok := parentProxy.(*backupParentPool)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "parent pool does not support selection"})
			return
		}
		if err := bp.setPreferred(req.Index); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "preferred": req.Index})
	})

	mux.HandleFunc("/api/reload", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		reloadRules()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/rulesets/update", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		statuses, started := ruleManager.TryUpdateAll(r.Context(), true)
		if !started {
			writeJSON(w, http.StatusConflict, map[string]any{
				"ok":       false,
				"busy":     true,
				"error":    "规则集正在更新中，请稍候",
				"ruleSets": statuses,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"ruleSets": statuses,
		})
	})

	mux.HandleFunc("/api/reset-network", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		resetNetworkState()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/clear-events", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		routeEvents.Clear()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/clear-temp-blocked", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		var req struct {
			Host string `json:"host"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req)
		}
		siteStat.ClearTempBlocked(strings.TrimSpace(req.Host))
		updateDirectList()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/reset-traffic", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		trafficStats.Reset()
		runtimeHealth.ResetCounters()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/faults", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		cat := r.URL.Query().Get("category")
		writeJSON(w, http.StatusOK, map[string]any{
			"faults": faultStore.List(cat),
		})
	})

	mux.HandleFunc("/api/clear-faults", func(w http.ResponseWriter, r *http.Request) {
		if !requirePOSTAndCSRF(w, r) {
			return
		}
		if err := faultStore.Clear(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/diagnose", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		diag, err := diagnoseRoute(
			r.URL.Query().Get("target"),
			r.URL.Query().Get("port"),
			r.URL.Query().Get("network"),
		)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, diag)
	})

	return webAuthMiddleware(mux)
}

type RouteDiagnosis struct {
	Target      string               `json:"target"`
	Host        string               `json:"host"`
	Domain      string               `json:"domain,omitempty"`
	Port        uint16               `json:"port"`
	Network     string               `json:"network"`
	Action      string               `json:"action"`
	Reason      string               `json:"reason"`
	ProxyName   string               `json:"proxyName,omitempty"`
	Upstream    string               `json:"upstream"`
	SiteState   string               `json:"siteState"`
	PortAllowed bool                 `json:"portAllowed"`
	WouldRace   bool                 `json:"wouldRace"`
	MatchedSets []RuleSetMatchDetail `json:"matchedSets"`
}

func formatDiagnosisParentLabel(p ParentProxy) string {
	switch v := p.(type) {
	case *socksParent:
		return "socks5://" + v.server
	case *httpParent:
		return "http://" + v.server
	default:
		if p != nil {
			return p.getServer()
		}
		return ""
	}
}

func resolveDiagnosisDefaultUpstream() string {
	if bp, ok := parentProxy.(*backupParentPool); ok && len(bp.parent) > 0 {
		idx := int(bp.preferred.Load())
		if idx < 0 || idx >= len(bp.parent) {
			idx = 0
		}
		return formatDiagnosisParentLabel(bp.parent[idx].ParentProxy)
	}
	if parentProxy != nil && !parentProxy.empty() {
		return "parent-pool"
	}
	return "no parent proxy configured"
}

func diagnoseRoute(rawTarget, portStr, network string) (RouteDiagnosis, error) {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return RouteDiagnosis{}, errors.New("target is required")
	}

	netLower := strings.ToLower(strings.TrimSpace(network))
	if netLower == "" {
		netLower = "tcp"
	}
	if netLower != "tcp" && netLower != "udp" {
		return RouteDiagnosis{}, fmt.Errorf("invalid network %q (expected tcp or udp)", network)
	}

	u, err := ParseRequestURI(target)
	if err != nil || u.Host == "" {
		return RouteDiagnosis{}, fmt.Errorf("invalid target %q", rawTarget)
	}

	if ps := strings.TrimSpace(portStr); ps != "" {
		if _, perr := parsePortNumber(ps); perr != nil {
			return RouteDiagnosis{}, perr
		}
		u.Port = ps
		u.HostPort = net.JoinHostPort(u.Host, ps)
	} else if u.Port == "" {
		u.Port = "443"
		u.HostPort = net.JoinHostPort(u.Host, "443")
	}

	portNum, err := parsePortNumber(u.Port)
	if err != nil {
		return RouteDiagnosis{}, err
	}

	vc := siteStat.PeekVisitCnt(u)
	hasParent := !parentProxy.empty()
	decision := decideInitialRouteWithMatcher(u, vc, hasParent, netLower, ruleManager.MatchReadOnly)
	matchedSets := ruleManager.MatchAll(u.Host, portNum, netLower)
	if matchedSets == nil {
		matchedSets = []RuleSetMatchDetail{}
	}

	var actionStr, upstreamStr string
	switch decision.mode {
	case routeBlock:
		actionStr = "block"
		upstreamStr = "blocked"
	case routeDirect:
		actionStr = "direct"
		upstreamStr = "direct"
	case routeProxyOnly:
		actionStr = "proxy"
		if decision.proxyName != "" {
			if pwf, rerr := resolveRuleProxy(decision.proxyName); rerr == nil {
				upstreamStr = decision.proxyName + " -> " + formatDiagnosisParentLabel(pwf.ParentProxy)
			} else {
				upstreamStr = "unconfigured (" + rerr.Error() + ")"
			}
		} else {
			upstreamStr = resolveDiagnosisDefaultUpstream()
		}
	case routeProxyWithDirectFallback:
		actionStr = "proxy"
		upstreamStr = resolveDiagnosisDefaultUpstream() + " (fallback: direct)"
	}

	portAllowed := isTunnelPortAllowed(u.Port)
	if netLower == "udp" {
		portAllowed = isUDPPortAllowed(portNum)
	}
	wouldRace := netLower == "tcp" &&
		decision.mode == routeDirect &&
		decision.reason != "always-direct" &&
		decision.reason != "no-parent" &&
		!strings.HasPrefix(decision.reason, "ruleset:") &&
		config.RaceDelay > 0 &&
		!vc.IsConfirmedDirect()

	return RouteDiagnosis{
		Target:      u.HostPort,
		Host:        u.Host,
		Domain:      u.Domain,
		Port:        portNum,
		Network:     netLower,
		Action:      actionStr,
		Reason:      decision.reason,
		ProxyName:   decision.proxyName,
		Upstream:    upstreamStr,
		SiteState:   describeVisitCnt(vc, time.Now()),
		PortAllowed: portAllowed,
		WouldRace:   wouldRace,
		MatchedSets: matchedSets,
	}, nil
}

func startWebServer(wg *sync.WaitGroup, stop <-chan struct{}) {
	defer wg.Done()

	if !isLoopbackListen(config.WebAddr) && config.WebAuth == "" && !auth.required {
		errl.Printf("WARNING: webAddr %s is non-loopback without webAuth; configure webAuth = user:pass to protect dashboard\n", config.WebAddr)
	}

	srv := &http.Server{
		Addr:              config.WebAddr,
		Handler:           newWebHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	info.Printf("COW %s web dashboard listening on http://%s\n", version, config.WebAddr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errl.Printf("web dashboard server error: %v\n", err)
	}
}
