package main

import (
	"html/template"
	"net"
	"time"
)

var directDialer = connectDirect

func connectDirect2(url *URL, siteInfo *VisitCnt, recursive bool) (net.Conn, error) {
	var c net.Conn
	var err error
	if siteInfo.AlwaysDirect() {
		c, err = net.Dial("tcp", url.HostPort)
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
		c, err = net.DialTimeout("tcp", url.HostPort, to)
	}
	if err != nil {
		debug.Printf("error direct connect to: %s %v\n", url.HostPort, err)
		if isErrTooManyOpenFd(err) && !recursive {
			return connectDirect2(url, siteInfo, true)
		}
		return nil, err
	}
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
func raceConnect(url *URL, siteInfo *VisitCnt) (net.Conn, error) {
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
			return res.conn, nil
		}
		if pconn, perr := parentProxy.connect(url); perr == nil {
			siteStat.TempBlocked(url)
			return pconn, nil
		}
		return nil, res.err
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
			return res.conn, nil
		}
		pres := <-parentCh
		if pres.err == nil {
			siteStat.TempBlocked(url)
			return pres.conn, nil
		}
		return nil, res.err
	case pres := <-parentCh:
		if pres.err == nil {
			go func() {
				if dres := <-directCh; dres.err == nil && dres.conn != nil {
					dres.conn.Close()
				} else if dres.err != nil {
					siteStat.TempBlocked(url)
				}
			}()
			return pres.conn, nil
		}
		dres := <-directCh
		if dres.err == nil {
			return dres.conn, nil
		}
		return nil, dres.err
	}
}

func routeConnect(url *URL, siteInfo *VisitCnt) (srvconn net.Conn, err error) {
	if config.AlwaysProxy {
		return parentProxy.connect(url)
	}

	if siteInfo.AsBlocked() && !parentProxy.empty() {
		if srvconn, err = parentProxy.connect(url); err == nil {
			return
		}
		if siteInfo.AlwaysBlocked() || siteInfo.AsTempBlocked() {
			return nil, err
		}
		return directDialer(url, siteInfo)
	}

	if parentProxy.empty() || siteInfo.AlwaysDirect() {
		return directDialer(url, siteInfo)
	}

	if config.RaceDelay > 0 && !siteInfo.IsConfirmedDirect() {
		return raceConnect(url, siteInfo)
	}

	if srvconn, err = directDialer(url, siteInfo); err == nil {
		return
	}

	if srvconn, socksErr := parentProxy.connect(url); socksErr == nil {
		siteStat.TempBlocked(url)
		return srvconn, nil
	}
	return nil, err
}

func genRouteErrMsg(r *Request, siteInfo *VisitCnt) template.HTML {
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
