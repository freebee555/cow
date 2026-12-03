package main

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// For once blocked site, use min dial/read timeout to make switching to
// parent proxy faster.
const minDialTimeout = 3 * time.Second
const minReadTimeout = 4 * time.Second
const defaultDialTimeout = 5 * time.Second
const defaultReadTimeout = 5 * time.Second
const maxTimeout = 15 * time.Second

var (
	dialTimeoutNs   atomic.Int64
	readTimeoutNs   atomic.Int64
	estimateFailCnt atomic.Int32
)

func init() {
	dialTimeoutNs.Store(int64(defaultDialTimeout))
	readTimeoutNs.Store(int64(defaultReadTimeout))
}

func getDialTimeout() time.Duration {
	return time.Duration(dialTimeoutNs.Load())
}

func setDialTimeout(d time.Duration) {
	dialTimeoutNs.Store(int64(d))
}

func getReadTimeout() time.Duration {
	return time.Duration(readTimeoutNs.Load())
}

func setReadTimeout(d time.Duration) {
	readTimeoutNs.Store(int64(d))
}

func parseEstimateTarget(target string) (host, reqPath string) {
	if idx := strings.IndexByte(target, '/'); idx != -1 {
		return target[:idx], target[idx:]
	}
	return target, "/"
}

func buildEstimateReq(target string) []byte {
	host, reqPath := parseEstimateTarget(target)
	const estimateReq = "GET %s HTTP/1.1\r\n" +
		"Host: %s\r\n" +
		"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.8; rv:11.0) Gecko/20100101 Firefox/11.0\r\n" +
		"Accept: */*\r\n" +
		"Accept-Language: en-us,en;q=0.5\r\n" +
		"Accept-Encoding: gzip, deflate\r\n" +
		"Connection: close\r\n\r\n"
	return []byte(fmt.Sprintf(estimateReq, reqPath, host))
}

// estimateTimeout tries to fetch a url and adjust timeout value according to
// how much time is spent on connect and fetch. This avoids incorrectly
// considering non-blocked sites as blocked when network connection is bad.
func estimateTimeout(target string, payload []byte) {
	buf := connectBufPool.Get().([]byte)
	defer connectBufPool.Put(buf)

	host, _ := parseEstimateTarget(target)
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "80")
	}

	var est time.Duration
	start := time.Now()
	c, err := newOutboundDialer(maxTimeout).Dial("tcp", addr)
	if err != nil {
		errl.Printf("estimateTimeout: can't connect to %s: %v, network has problem?\n",
			target, err)
		goto onErr
	}
	defer c.Close()

	c.SetDeadline(time.Now().Add(maxTimeout))

	est = time.Since(start) * 5
	if est > maxTimeout {
		est = maxTimeout
	}
	if est > config.DialTimeout {
		setDialTimeout(est)
		debug.Println("new dial timeout:", est)
	} else if getDialTimeout() != config.DialTimeout {
		setDialTimeout(config.DialTimeout)
		debug.Println("new dial timeout:", config.DialTimeout)
	}

	start = time.Now()
	if _, err = c.Write(payload); err != nil {
		errl.Println("estimateTimeout: error sending request:", err)
		goto onErr
	}
	for err == nil {
		_, err = c.Read(buf)
	}
	if err != io.EOF {
		errl.Printf("estimateTimeout: error getting %s: %v, network has problem?\n",
			target, err)
		goto onErr
	}
	est = time.Since(start) * 10
	if est > maxTimeout {
		est = maxTimeout
	}
	if est > config.ReadTimeout {
		setReadTimeout(est)
		debug.Println("new read timeout:", est)
	} else if getReadTimeout() != config.ReadTimeout {
		setReadTimeout(config.ReadTimeout)
		debug.Println("new read timeout:", config.ReadTimeout)
	}

	if estimateFailCnt.Swap(0) >= 2 {
		resetNetworkState()
	}
	return
onErr:
	estimateFailCnt.Add(1)
	nd := getDialTimeout() + 2*time.Second
	if nd > maxTimeout {
		nd = maxTimeout
	}
	setDialTimeout(nd)

	nr := getReadTimeout() + 2*time.Second
	if nr > maxTimeout {
		nr = maxTimeout
	}
	setReadTimeout(nr)
}

func runEstimateTimeout() {
	defer recoverGoroutine("runEstimateTimeout")
	setReadTimeout(config.ReadTimeout)
	setDialTimeout(config.DialTimeout)

	payload := buildEstimateReq(config.EstimateTarget)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		estimateTimeout(config.EstimateTarget, payload)
		select {
		case <-ticker.C:
		case <-quit:
			return
		}
	}
}

// Guess network status based on consecutive probe failures to estimateTarget.
func networkBad() bool {
	return estimateFailCnt.Load() >= 2
}
