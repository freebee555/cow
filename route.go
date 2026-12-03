package main

import (
	"errors"
	"fmt"
	"html/template"
	"net"
	"strings"
	"time"
)

var directDialer = connectDirect

func enableTCPKeepAlive(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func connectDirect2(url *URL, siteInfo *VisitCnt, recursive bool) (net.Conn, error) {
	var c net.Conn
	var err error
	if siteInfo.AlwaysDirect() {
		c, err = newOutboundDialer(maxTimeout).Dial("tcp", url.HostPort)
	} else {
		to := getDialTimeout()
		if siteInfo.OnceBlocked() && to >= defaultDialTimeout {
			// If once blocked, decrease timeout to switch to parent proxy faster.
			to = minDialTimeout
		} else if siteInfo.AsDirect() {
			// If usually can be accessed directly, increase timeout to avoid
			// problems when network condition is bad.
			to = maxTimeout
		}
		c, err = newOutboundDialer(to).Dial("tcp", url.HostPort)
	}
	if err != nil {
		debug.Printf("error direct connect to: %s %v\n", url.HostPort, err)
		if isErrTooManyOpenFd(err) && !recursive {
			return connectDirect2(url, siteInfo, true)
		}
		return nil, err
	}
	enableTCPKeepAlive(c)
	return directConn{c}, nil
}

func connectDirect(url *URL, siteInfo *VisitCnt) (net.Conn, error) {
	return connectDirect2(url, siteInfo, false)
}

func isErrTimeout(err error) bool {
	if ne, ok := err.(net.Error); ok {
		return ne.Timeout()
	}
	return false
}

func isHttpErrCode(err error) bool {
	if config.HttpErrorCode <= 0 {
		return false
	}
	if err == CustomHttpErr {
		return true
	}
	return false
}

func maybeBlocked(err error) bool {
	if parentProxy.empty() {
		return false
	}
	return isErrTimeout(err) || isErrConnReset(err) || isHttpErrCode(err)
}

type raceResult struct {
	conn net.Conn
	err  error
}

// raceConnect dials direct first, and if direct hasn't succeeded within
// RaceDelay, launches a parallel parent proxy dial and returns the winner.
func raceConnect(url *URL, siteInfo *VisitCnt) (net.Conn, string, error) {
	delay := config.RaceDelay
	if siteInfo.OnceBlocked() && delay > 250*time.Millisecond {
		delay /= 2
	}

	directCh := make(chan raceResult, 1)
	go func() {
		c, err := directDialer(url, siteInfo)
		directCh <- raceResult{conn: c, err: err}
	}()

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case res := <-directCh:
		if res.err == nil {
			return res.conn, "race-direct", nil
		}
		if pconn, perr := parentProxy.connect(url); perr == nil {
			siteStat.TempBlocked(url)
			return pconn, "direct-fallback", nil
		}
		return nil, "race-failed", res.err
	case <-timer.C:
	}

	parentCh := make(chan raceResult, 1)
	go func() {
		c, err := parentProxy.connect(url)
		parentCh <- raceResult{conn: c, err: err}
	}()

	select {
	case res := <-directCh:
		if res.err == nil {
			go func() {
				if pres := <-parentCh; pres.err == nil && pres.conn != nil {
					pres.conn.Close()
				}
			}()
			return res.conn, "race-direct", nil
		}
		pres := <-parentCh
		if pres.err == nil {
			siteStat.TempBlocked(url)
			return pres.conn, "direct-fallback", nil
		}
		return nil, "race-failed", res.err
	case pres := <-parentCh:
		if pres.err == nil {
			go func() {
				if dres := <-directCh; dres.err == nil && dres.conn != nil {
					dres.conn.Close()
				} else if dres.err != nil {
					siteStat.TempBlocked(url)
				}
			}()
			return pres.conn, "race-proxy", nil
		}
		dres := <-directCh
		if dres.err == nil {
			return dres.conn, "race-direct", nil
		}
		return nil, "race-failed", dres.err
	}
}

func connUpstreamLabel(c net.Conn) string {
	if c == nil {
		return ""
	}
	if _, ok := c.(directConn); ok {
		return "direct"
	}
	if sc, ok := c.(socksConn); ok && sc.parent != nil {
		return socksParentLabel(sc.parent)
	}
	if hc, ok := c.(httpConn); ok && hc.parent != nil {
		return httpParentLabel(hc.parent)
	}
	return fmt.Sprint(c)
}

func blockedReason(siteInfo *VisitCnt) string {
	if siteInfo.AlwaysBlocked() {
		return "always-blocked"
	}
	if siteInfo.AsTempBlocked() {
		return "temp-blocked"
	}
	return "learned-blocked"
}

type routeMode uint8

const (
	routeDirect routeMode = iota
	routeProxyOnly
	routeProxyWithDirectFallback
	routeBlock
)

var errBlockedByRule = errors.New("blocked by custom ruleset")

type routeDecision struct {
	mode      routeMode
	reason    string
	proxyName string
}

func routePoolKey(hostPort string, decision routeDecision) string {
	switch decision.mode {
	case routeDirect:
		return hostPort + "|direct"
	case routeProxyOnly:
		if decision.proxyName != "" {
			return hostPort + "|proxy:" + decision.proxyName
		}
		return hostPort + "|proxy"
	case routeProxyWithDirectFallback:
		return hostPort + "|proxy-fb"
	case routeBlock:
		return hostPort + "|block"
	default:
		return hostPort + "|direct"
	}
}

// decideInitialRouteForURL computes the shared Option B routing policy for both
// TCP/HTTP tunnels and SOCKS5 UDP associations:
// explicit direct/blocked overrides > custom ruleSets > alwaysProxy > implicit local/direct > learned stats.
func decideInitialRouteForURL(url *URL, siteInfo *VisitCnt, hasParent bool, network string) routeDecision {
	return decideInitialRouteWithMatcher(url, siteInfo, hasParent, network, ruleManager.Match)
}

func decideInitialRouteWithMatcher(url *URL, siteInfo *VisitCnt, hasParent bool, network string, matchFn func(string, uint16, string) (RuleAction, string, bool)) routeDecision {
	if siteInfo != nil && siteInfo != alwaysDirectVisitCnt {
		if siteInfo.AlwaysDirect() {
			return routeDecision{mode: routeDirect, reason: "always-direct"}
		}
		if siteInfo.AlwaysBlocked() {
			return routeDecision{mode: routeProxyOnly, reason: "always-blocked"}
		}
	}

	if url != nil && matchFn != nil {
		port := parsePortOrZero(url.Port)
		if act, name, matched := matchFn(url.Host, port, network); matched {
			reason := "ruleset:" + name
			switch {
			case act == RuleActionBlock:
				return routeDecision{mode: routeBlock, reason: reason}
			case act == RuleActionDirect:
				return routeDecision{mode: routeDirect, reason: reason}
			case isProxyRuleAction(act):
				return routeDecision{mode: routeProxyOnly, reason: reason, proxyName: string(act)}
			}
		}
	}

	if config.AlwaysProxy {
		return routeDecision{mode: routeProxyOnly, reason: "always-proxy"}
	}
	if siteInfo != nil && siteInfo.AlwaysDirect() {
		return routeDecision{mode: routeDirect, reason: "always-direct"}
	}
	if siteInfo != nil && siteInfo.AsBlocked() && hasParent {
		if siteInfo.AsTempBlocked() {
			return routeDecision{mode: routeProxyOnly, reason: "temp-blocked"}
		}
		return routeDecision{mode: routeProxyWithDirectFallback, reason: "learned-blocked"}
	}
	if !hasParent {
		return routeDecision{mode: routeDirect, reason: "no-parent"}
	}
	return routeDecision{mode: routeDirect, reason: "direct"}
}

func decideInitialRoute(siteInfo *VisitCnt, hasParent bool) routeDecision {
	return decideInitialRouteForURL(nil, siteInfo, hasParent, "")
}

func routeConnect(url *URL, siteInfo *VisitCnt) (srvconn net.Conn, err error) {
	return routeConnectWithMeta(url, siteInfo, "", "")
}

func routeConnectWithMeta(url *URL, siteInfo *VisitCnt, protocol, clientIP string) (srvconn net.Conn, err error) {
	start := time.Now()
	var action, reason string

	defer func() {
		if protocol == "" {
			return
		}
		ev := RouteEvent{
			Protocol:   protocol,
			Host:       url.Host,
			HostPort:   url.HostPort,
			Domain:     url.Domain,
			Client:     clientIP,
			Action:     action,
			Reason:     reason,
			DurationMs: time.Since(start).Milliseconds(),
		}
		if err != nil {
			if errors.Is(err, errBlockedByRule) {
				ev.Action = "blocked"
			} else {
				ev.Action = "failed"
				ev.Error = err.Error()
			}
		} else {
			ev.Upstream = connUpstreamLabel(srvconn)
		}
		routeEvents.Record(ev)
	}()

	hasParent := !parentProxy.empty()
	decision := decideInitialRouteForURL(url, siteInfo, hasParent, "tcp")
	switch decision.mode {
	case routeBlock:
		trafficStats.IncBlocked()
		action, reason = "blocked", decision.reason
		return nil, errBlockedByRule
	case routeProxyOnly:
		reason = decision.reason
		if protocol == "SOCKS5-RETRY" || protocol == "TPROXY-RETRY" {
			action = "retry-proxy"
		} else {
			action = "proxy"
		}
		if decision.proxyName != "" {
			return connectRuleProxy(decision.proxyName, url)
		}
		return parentProxy.connect(url)
	case routeProxyWithDirectFallback:
		reason = decision.reason
		if protocol == "SOCKS5-RETRY" || protocol == "TPROXY-RETRY" {
			action = "retry-proxy"
		} else {
			action = "proxy"
		}
		if srvconn, err = parentProxy.connect(url); err == nil {
			return
		}
		action, reason = "direct", "blocked-fallback-direct"
		return directDialer(url, siteInfo)
	}

	if decision.reason == "always-direct" || decision.reason == "no-parent" || strings.HasPrefix(decision.reason, "ruleset:") {
		action, reason = "direct", decision.reason
		return directDialer(url, siteInfo)
	}

	if config.RaceDelay > 0 && !siteInfo.IsConfirmedDirect() {
		srvconn, reason, err = raceConnect(url, siteInfo)
		switch reason {
		case "race-direct":
			action = "race-direct"
		case "race-proxy", "direct-fallback":
			action = "race-proxy"
		default:
			action = "failed"
		}
		return srvconn, err
	}

	if srvconn, err = directDialer(url, siteInfo); err == nil {
		action = "direct"
		if siteInfo.IsConfirmedDirect() {
			reason = "confirmed-direct"
		} else {
			reason = "direct"
		}
		return
	}

	if srvconn, socksErr := parentProxy.connect(url); socksErr == nil {
		siteStat.TempBlocked(url)
		action, reason = "proxy", "direct-fallback"
		return srvconn, nil
	}
	action, reason = "failed", "direct-and-proxy-failed"
	return nil, err
}

func genRouteErrMsg(r *Request, siteInfo *VisitCnt) template.HTML {
	if r != nil && r.URL != nil {
		decision := decideInitialRouteForURL(r.URL, siteInfo, !parentProxy.empty(), "tcp")
		if decision.mode == routeProxyOnly && decision.proxyName != "" {
			return genErrMsg(r, nil, fmt.Sprintf("Parent proxy (%s) connection failed, matched by %s.", decision.proxyName, decision.reason))
		}
	}
	if config.AlwaysProxy {
		return genErrMsg(r, nil, "Parent proxy connection failed, always use parent proxy.")
	}
	if siteInfo.AsBlocked() && !parentProxy.empty() {
		if siteInfo.AlwaysBlocked() {
			return genErrMsg(r, nil, "Parent proxy connection failed, always blocked site.")
		}
		if siteInfo.AsTempBlocked() {
			return genErrMsg(r, nil, "Parent proxy connection failed, temporarily blocked site.")
		}
		return genErrMsg(r, nil, "Parent proxy and direct connection failed, maybe blocked site.")
	}
	if parentProxy.empty() {
		return genErrMsg(r, nil, "Direct connection failed, no parent proxy.")
	}
	if siteInfo.AlwaysDirect() {
		return genErrMsg(r, nil, "Direct connection failed, always direct site.")
	}
	return genErrMsg(r, nil, "Direct and parent proxy connection failed, maybe blocked site.")
}
