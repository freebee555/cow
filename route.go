package main

import (
	"net"
)

func connectDirect2(url *URL, siteInfo *VisitCnt, recursive bool) (net.Conn, error) {
	var c net.Conn
	var err error
	if siteInfo.AlwaysDirect() {
		c, err = net.Dial("tcp", url.HostPort)
	} else {
		to := dialTimeout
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
		return connectDirect(url, siteInfo)
	}

	if srvconn, err = connectDirect(url, siteInfo); err == nil {
		return
	}
	if parentProxy.empty() || siteInfo.AlwaysDirect() {
		return nil, err
	}

	if srvconn, socksErr := parentProxy.connect(url); socksErr == nil {
		siteStat.TempBlocked(url)
		return srvconn, nil
	}
	return nil, err
}

func genRouteErrMsg(r *Request, siteInfo *VisitCnt) string {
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
