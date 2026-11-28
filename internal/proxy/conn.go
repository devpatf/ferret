package proxy

import (
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// ChannelConn adapts an SSH channel to net.Conn (used to run the inner SSH server of the
// ProxyJump interception on a direct-tcpip channel). Deadlines are not supported; callers bound
// the handshake with a timer that closes the channel.
type ChannelConn struct {
	ssh.Channel
	Local, Remote net.Addr
}

func (c *ChannelConn) LocalAddr() net.Addr                { return c.Local }
func (c *ChannelConn) RemoteAddr() net.Addr               { return c.Remote }
func (c *ChannelConn) SetDeadline(t time.Time) error      { return nil }
func (c *ChannelConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *ChannelConn) SetWriteDeadline(t time.Time) error { return nil }

var _ net.Conn = (*ChannelConn)(nil)
