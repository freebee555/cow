//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func tproxyListenControl(isUDP bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				sockErr = err
				return
			}
			switch network {
			case "tcp6", "udp6":
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
					sockErr = err
					return
				}
				if isUDP {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1); err != nil {
						sockErr = err
						return
					}
				}
				// Best-effort IPv4 options on dual-stack sockets (ignore ENOPROTOOPT when V6ONLY=1).
				_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
				if isUDP {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
				}
			default:
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
					sockErr = err
					return
				}
				if isUDP {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); err != nil {
						sockErr = err
						return
					}
				}
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func tproxyReplyControl() func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
				sockErr = err
				return
			}
			switch network {
			case "udp6":
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
					sockErr = err
					return
				}
			default:
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
					sockErr = err
					return
				}
			}
			if config.TProxyMark > 0 {
				if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, config.TProxyMark); err != nil {
					sockErr = err
					return
				}
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func parseOrigDstFromOOB(oob []byte) (netip.AddrPort, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, m := range msgs {
		if m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_ORIGDSTADDR {
			if ap, ok := parseOrigDstSockaddr(false, m.Data); ok {
				return ap, nil
			}
		}
		if m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_ORIGDSTADDR {
			if ap, ok := parseOrigDstSockaddr(true, m.Data); ok {
				return ap, nil
			}
		}
	}
	return netip.AddrPort{}, errors.New("tproxy: missing IP_ORIGDSTADDR control message")
}

type linuxReplySocketEntry struct {
	conn     *net.UDPConn
	lastUsed int64
}

type linuxTProxyReplyPool struct {
	maxSockets int
	idleTO     time.Duration

	mu      sync.Mutex
	sockets map[netip.AddrPort]*linuxReplySocketEntry
	closed  bool

	closeOnce sync.Once
	done      chan struct{}
	wg        sync.WaitGroup
}

func newLinuxTProxyReplyPool() *linuxTProxyReplyPool {
	p := &linuxTProxyReplyPool{
		maxSockets: 256,
		idleTO:     60 * time.Second,
		sockets:    make(map[netip.AddrPort]*linuxReplySocketEntry),
		done:       make(chan struct{}),
	}
	p.wg.Add(1)
	go func() {
		defer recoverGoroutine("linuxTProxyReplyPool.reaper")
		defer p.wg.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-p.done:
				return
			case now := <-ticker.C:
				p.reapIdle(now)
			}
		}
	}()
	return p
}

func (p *linuxTProxyReplyPool) reapIdle(now time.Time) {
	cutoff := now.Add(-p.idleTO).UnixNano()
	var toClose []*net.UDPConn
	p.mu.Lock()
	for k, e := range p.sockets {
		if e.lastUsed <= cutoff {
			delete(p.sockets, k)
			toClose = append(toClose, e.conn)
		}
	}
	p.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (p *linuxTProxyReplyPool) getOrBind(origDst netip.AddrPort) (*net.UDPConn, error) {
	nowUnix := time.Now().UnixNano()
	var evicted *net.UDPConn

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("tproxy reply pool closed")
	}
	if e, ok := p.sockets[origDst]; ok {
		e.lastUsed = nowUnix
		c := e.conn
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()

	network := "udp4"
	if origDst.Addr().Is6() {
		network = "udp6"
	}
	lc := &net.ListenConfig{Control: tproxyReplyControl()}
	pc, err := lc.ListenPacket(context.Background(), network, origDst.String())
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("tproxy reply socket is not *net.UDPConn")
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = uc.Close()
		return nil, errors.New("tproxy reply pool closed")
	}
	if e, ok := p.sockets[origDst]; ok {
		e.lastUsed = nowUnix
		existing := e.conn
		p.mu.Unlock()
		_ = uc.Close()
		return existing, nil
	}
	if len(p.sockets) >= p.maxSockets {
		var oldestKey netip.AddrPort
		var oldestTS int64
		first := true
		for k, e := range p.sockets {
			if first || e.lastUsed < oldestTS {
				oldestKey = k
				oldestTS = e.lastUsed
				first = false
			}
		}
		if !first {
			evicted = p.sockets[oldestKey].conn
			delete(p.sockets, oldestKey)
		}
	}
	p.sockets[origDst] = &linuxReplySocketEntry{conn: uc, lastUsed: nowUnix}
	p.mu.Unlock()

	if evicted != nil {
		_ = evicted.Close()
	}
	return uc, nil
}

func (p *linuxTProxyReplyPool) drop(origDst netip.AddrPort, target *net.UDPConn) {
	p.mu.Lock()
	e, ok := p.sockets[origDst]
	if ok && (target == nil || e.conn == target) {
		delete(p.sockets, origDst)
	} else {
		ok = false
	}
	p.mu.Unlock()
	if ok && e.conn != nil {
		_ = e.conn.Close()
	}
}

func (p *linuxTProxyReplyPool) SendReply(origDst, clientAddr netip.AddrPort, payload []byte) error {
	origDst = netip.AddrPortFrom(origDst.Addr().Unmap(), origDst.Port())
	clientAddr = netip.AddrPortFrom(clientAddr.Addr().Unmap(), clientAddr.Port())
	uc, err := p.getOrBind(origDst)
	if err != nil {
		return err
	}
	if _, err := uc.WriteToUDPAddrPort(payload, clientAddr); err != nil {
		p.drop(origDst, uc)
		return err
	}
	return nil
}

func (p *linuxTProxyReplyPool) Close() {
	p.closeOnce.Do(func() {
		close(p.done)
		p.wg.Wait()

		p.mu.Lock()
		p.closed = true
		var toClose []*net.UDPConn
		for k, e := range p.sockets {
			delete(p.sockets, k)
			toClose = append(toClose, e.conn)
		}
		p.mu.Unlock()

		for _, c := range toClose {
			_ = c.Close()
		}
	})
}

func (tp *tproxyProxy) servePlatform(wg *sync.WaitGroup, quit <-chan struct{}) {
	defer wg.Done()

	tcpLC := &net.ListenConfig{Control: tproxyListenControl(false)}
	ln, err := tcpLC.Listen(context.Background(), "tcp", tp.addr)
	if err != nil {
		fmt.Println("listen tproxy tcp failed:", err)
		return
	}

	udpLC := &net.ListenConfig{Control: tproxyListenControl(true)}
	pc, err := udpLC.ListenPacket(context.Background(), "udp", tp.addr)
	if err != nil {
		_ = ln.Close()
		fmt.Println("listen tproxy udp failed:", err)
		return
	}
	udpConn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		_ = ln.Close()
		fmt.Println("listen tproxy udp failed: unexpected PacketConn type")
		return
	}

	replyPool := newLinuxTProxyReplyPool()
	udpMgr := newTProxyUDPManager(tp.addr, replyPool)

	var exit atomic.Bool
	go func() {
		<-quit
		exit.Store(true)
		_ = ln.Close()
		_ = udpConn.Close()
	}()

	var udpWG sync.WaitGroup
	udpWG.Add(1)
	go func() {
		defer recoverGoroutine("tproxy udp ReadMsg loop")
		defer udpWG.Done()
		buf := make([]byte, maxSocksUDPPacketSize)
		oob := make([]byte, 256)
		var udpBackoff acceptErrorBackoff
		for {
			n, oobn, _, srcAddr, rerr := udpConn.ReadMsgUDPAddrPort(buf, oob)
			if rerr != nil {
				if exit.Load() {
					break
				}
				udpBackoff.onError("tproxy-udp", udpConn.LocalAddr().String(), rerr)
				continue
			}
			udpBackoff.reset()
			origDst, oerr := parseOrigDstFromOOB(oob[:oobn])
			if oerr != nil || n == 0 {
				if oerr != nil {
					runtimeHealth.IncUDPDrop()
					faultStore.Record("tproxy-udp", tp.addr, "", oerr.Error())
				}
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			udpMgr.handlePacket(srcAddr, origDst, pkt)
		}
	}()

	info.Printf("COW %s listen tproxy (tcp+udp) %s (mark=%d sniff=%v)\n",
		version, tp.addr, config.TProxyMark, config.TProxySniff)

	var acceptBackoff acceptErrorBackoff
	for {
		conn, err := ln.Accept()
		if err != nil && !exit.Load() {
			acceptBackoff.onError("tproxy", ln.Addr().String(), err)
			continue
		}
		acceptBackoff.reset()
		if exit.Load() {
			debug.Println("exiting the tproxy listener")
			break
		}
		ta, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok {
			conn.Close()
			continue
		}
		origDst := netip.AddrPortFrom(ta.AddrPort().Addr().Unmap(), uint16(ta.Port))
		if isTProxySelfTarget(origDst, tp.addr) {
			conn.Close()
			continue
		}
		if !prepareAcceptedClientConn(conn, "tproxy") {
			continue
		}
		go handleTProxyTCPConn(conn, origDst)
	}

	_ = udpConn.Close()
	udpWG.Wait()
	udpMgr.Close()
}
