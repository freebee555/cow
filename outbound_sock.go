package main

import (
	"context"
	"net"
	"strconv"
	"time"
)

func newOutboundDialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{
		Timeout: timeout,
		Control: outboundSockControl,
	}
	if config.TProxyMark > 0 {
		d.Resolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{
					Timeout: timeout,
					Control: outboundSockControl,
				}).DialContext(ctx, network, address)
			},
		}
	}
	return d
}

func listenOutboundPacket(network, address string) (net.PacketConn, error) {
	lc := &net.ListenConfig{
		Control: outboundSockControl,
	}
	return lc.ListenPacket(context.Background(), network, address)
}

func resolveOutboundUDPAddr(host string, port uint16) (*net.UDPAddr, error) {
	if config.TProxyMark <= 0 {
		return net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: int(port)}, nil
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{
				Timeout: defaultDialTimeout,
				Control: outboundSockControl,
			}).DialContext(ctx, network, address)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultDialTimeout)
	defer cancel()
	ips, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return &net.UDPAddr{IP: ips[0].IP, Port: int(port), Zone: ips[0].Zone}, nil
}
