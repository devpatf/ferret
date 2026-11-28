package sshd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// PROXY protocol v2 (haproxy proxy-protocol.txt §2.2). Only accepted from trusted proxies.

var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

const maxProxyHeader = 2048

var errProxyHeader = errors.New("invalid PROXY protocol v2 header")

// readProxyV2 reads a PROXY v2 header from c. It returns the client address (nil for LOCAL
// connections, e.g. health checks, or unknown families).
func readProxyV2(c net.Conn, timeout time.Duration) (net.Addr, error) {
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	defer c.SetReadDeadline(time.Time{})
	var hdr [16]byte
	// fail fast on clients that do not send a header at all
	if _, err := io.ReadFull(c, hdr[:1]); err != nil {
		return nil, err
	}
	if hdr[0] != proxyV2Sig[0] {
		return nil, errProxyHeader
	}
	if _, err := io.ReadFull(c, hdr[1:]); err != nil {
		return nil, err
	}
	return parseProxyV2(hdr[:], func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := io.ReadFull(c, b)
		return b, err
	})
}

func parseProxyV2(hdr []byte, read func(int) ([]byte, error)) (net.Addr, error) {
	if len(hdr) != 16 || !bytes.Equal(hdr[:12], proxyV2Sig) || hdr[12]>>4 != 2 {
		return nil, errProxyHeader
	}
	cmd := hdr[12] & 0x0f
	fam := hdr[13]
	n := int(binary.BigEndian.Uint16(hdr[14:16]))
	if n > maxProxyHeader {
		return nil, errProxyHeader
	}
	body, err := read(n)
	if err != nil {
		return nil, err
	}
	switch cmd {
	case 0x0: // LOCAL
		return nil, nil
	case 0x1: // PROXY
	default:
		return nil, errProxyHeader
	}
	switch fam {
	case 0x11: // TCP over IPv4
		if len(body) < 12 {
			return nil, errProxyHeader
		}
		ip := netip.AddrFrom4([4]byte(body[0:4]))
		port := binary.BigEndian.Uint16(body[8:10])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, port)), nil
	case 0x21: // TCP over IPv6
		if len(body) < 36 {
			return nil, errProxyHeader
		}
		ip := netip.AddrFrom16([16]byte(body[0:16])).Unmap()
		port := binary.BigEndian.Uint16(body[32:34])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, port)), nil
	case 0x00: // UNSPEC
		return nil, nil
	}
	return nil, errProxyHeader
}

// proxiedConn reports the client address from the PROXY header.
type proxiedConn struct {
	net.Conn
	remote net.Addr
}

func (c *proxiedConn) RemoteAddr() net.Addr { return c.remote }

func addrIP(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		ip, _ := netip.AddrFromSlice(t.IP)
		return ip.Unmap()
	}
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}
