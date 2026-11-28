package proxy

import (
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

// ChannelHook can take over a new channel before the proxy handles it (ProxyJump interception).
// It returns true if it handled (accepted or rejected) the channel.
type ChannelHook func(nc ssh.NewChannel) bool

// Serve bridges all channels and global requests of the client connection until either side
// closes or the session is terminated, then finishes the session.
func (s *Session) Serve(conn ssh.Conn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, hook ChannelHook) {
	s.mu.Lock()
	s.downConn = conn
	s.mu.Unlock()
	select {
	case <-s.done:
		// terminated before we started serving
		_ = conn.Close()
	default:
	}
	s.startUpstreamHandlers()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.globalRequests(reqs)
	}()
	for nc := range chans {
		if hook != nil && hook(nc) {
			continue
		}
		s.touch()
		switch nc.ChannelType() {
		case "session":
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.handleSession(nc)
			}()
		case "direct-tcpip":
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.handleDirectTCPIP(nc)
			}()
		case "x11":
			s.deny("x11", &core.Decision{Reasons: []string{"X11 forwarding is never allowed"}}, nil)
			_ = nc.Reject(ssh.Prohibited, "X11 forwarding is not allowed")
		default:
			s.deny(nc.ChannelType(), &core.Decision{Reasons: []string{"unsupported channel type"}}, nil)
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
	reason := "client disconnected"
	if s.upstreamClosed() {
		reason = "target closed the connection"
	}
	s.finish(reason)
}

// Adopt bridges an already accepted session channel on which the client has requested a shell
// (target picker). It blocks until the channel ends and then finishes the session.
func (s *Session) Adopt(conn ssh.Conn, ch ssh.Channel, reqs <-chan *ssh.Request, pty *PtyRequest, env [][2]string) {
	s.mu.Lock()
	s.downConn = conn
	s.mu.Unlock()
	s.startUpstreamHandlers()
	sc, err := s.newSessionChan(ch)
	if err != nil {
		go func() {
			for r := range reqs {
				reply(r, false)
			}
		}()
		_, _ = ch.Stderr().Write([]byte("ferret: target refused the session: " + sanitizeLine(err.Error()) + "\r\n"))
		_ = ch.Close()
		s.finish("target refused session")
		return
	}
	sc.adopt(pty, env)
	sc.run(reqs)
	s.finish("session closed")
}

func (s *Session) upstreamClosed() bool {
	select {
	case <-s.ctx.Done():
		return true
	default:
		return false
	}
}

func (s *Session) startUpstreamHandlers() {
	fwd := s.upstream.HandleChannelOpen("forwarded-tcpip")
	agent := s.upstream.HandleChannelOpen("auth-agent@openssh.com")
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			select {
			case nc, ok := <-fwd:
				if !ok {
					fwd = nil
					if agent == nil {
						return
					}
					continue
				}
				s.wg.Add(1)
				go func() { defer s.wg.Done(); s.handleForwardedTCPIP(nc) }()
			case nc, ok := <-agent:
				if !ok {
					agent = nil
					if fwd == nil {
						return
					}
					continue
				}
				s.wg.Add(1)
				go func() { defer s.wg.Done(); s.handleAgentChannel(nc) }()
			case <-s.ctx.Done():
				// Drain: the client library closes these channels when the connection ends.
				for fwd != nil || agent != nil {
					select {
					case nc, ok := <-fwd:
						if !ok {
							fwd = nil
						} else {
							_ = nc.Reject(ssh.ConnectionFailed, "session ended")
						}
					case nc, ok := <-agent:
						if !ok {
							agent = nil
						} else {
							_ = nc.Reject(ssh.ConnectionFailed, "session ended")
						}
					}
				}
				return
			}
		}
	}()
}

// ---------- global requests (remote forwarding) ----------

type tcpipForwardMsg struct {
	Addr string
	Port uint32
}

type remoteForward struct {
	key     string
	addr    string
	port    uint32
	opened  time.Time
	in, out atomic.Int64
	conns   atomic.Int64
	closeMu sync.Once
}

func (s *Session) globalRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		s.touch()
		switch req.Type {
		case "tcpip-forward":
			s.tcpipForward(req)
		case "cancel-tcpip-forward":
			s.cancelTCPIPForward(req)
		default:
			// keepalive@openssh.com, no-more-sessions@openssh.com, hostkeys-prove-00@openssh.com …
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (s *Session) tcpipForward(req *ssh.Request) {
	var m tcpipForwardMsg
	if err := ssh.Unmarshal(req.Payload, &m); err != nil || len(m.Addr) > 255 || m.Port > 65535 {
		_ = req.Reply(false, nil)
		return
	}
	bind := net.JoinHostPort(m.Addr, strconv.Itoa(int(m.Port)))
	dec := s.authorize(core.ActionRemoteForward, bind)
	if !dec.Allowed {
		s.deny("remote_forward", dec, map[string]any{"bind": bind})
		_ = req.Reply(false, nil)
		return
	}
	ok, payload, err := s.upstream.SendRequest("tcpip-forward", true, req.Payload)
	if err != nil || !ok {
		_ = req.Reply(false, nil)
		return
	}
	port := m.Port
	if port == 0 && len(payload) >= 4 {
		var r struct{ Port uint32 }
		if ssh.Unmarshal(payload, &r) == nil {
			port = r.Port
		}
	}
	f := &remoteForward{addr: m.Addr, port: port, opened: s.deps.now()}
	f.key = net.JoinHostPort(m.Addr, strconv.Itoa(int(port)))
	if err := s.event(audit.TForwardOpened, audit.SevInfo, audit.OutcomeSuccess, map[string]any{"kind": "remote", "bind": f.key}); err != nil {
		_ = req.Reply(false, nil)
		return
	}
	s.mu.Lock()
	s.remote[f.key] = f
	s.mu.Unlock()
	_ = req.Reply(true, payload)
}

func (s *Session) cancelTCPIPForward(req *ssh.Request) {
	var m tcpipForwardMsg
	if err := ssh.Unmarshal(req.Payload, &m); err != nil {
		_ = req.Reply(false, nil)
		return
	}
	key := net.JoinHostPort(m.Addr, strconv.Itoa(int(m.Port)))
	s.mu.Lock()
	f := s.remote[key]
	delete(s.remote, key)
	s.mu.Unlock()
	if f == nil {
		_ = req.Reply(false, nil)
		return
	}
	ok, _, err := s.upstream.SendRequest("cancel-tcpip-forward", true, req.Payload)
	_ = req.Reply(ok && err == nil, nil)
	s.remoteClosed(f, "canceled")
}

func (s *Session) remoteClosed(f *remoteForward, reason string) {
	f.closeMu.Do(func() {
		_ = s.audit(audit.TForwardClosed, audit.SevInfo, audit.OutcomeSuccess, map[string]any{
			"kind": "remote", "bind": f.key, "reason": reason, "connections": f.conns.Load(),
			"bytes_in": f.in.Load(), "bytes_out": f.out.Load(), "duration_s": int64(s.deps.now().Sub(f.opened).Seconds()),
		})
	})
}

type forwardedTCPIPMsg struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

// handleForwardedTCPIP bridges a connection arriving at a remote forward on the target.
func (s *Session) handleForwardedTCPIP(nc ssh.NewChannel) {
	var m forwardedTCPIPMsg
	if err := ssh.Unmarshal(nc.ExtraData(), &m); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	key := net.JoinHostPort(m.Addr, strconv.Itoa(int(m.Port)))
	s.mu.Lock()
	f := s.remote[key]
	dc := s.downConn
	s.mu.Unlock()
	if f == nil || dc == nil {
		_ = nc.Reject(ssh.Prohibited, "no such forward")
		return
	}
	// re-check the policy for every connection
	if dec := s.authorize(core.ActionRemoteForward, key); !dec.Allowed {
		s.deny("remote_forward", dec, map[string]any{"bind": key})
		_ = nc.Reject(ssh.Prohibited, "denied by policy")
		return
	}
	down, downReqs, err := dc.OpenChannel("forwarded-tcpip", nc.ExtraData())
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "client refused")
		return
	}
	up, upReqs, err := nc.Accept()
	if err != nil {
		_ = down.Close()
		return
	}
	go ssh.DiscardRequests(downReqs)
	go ssh.DiscardRequests(upReqs)
	f.conns.Add(1)
	// target → client is "in" for a remote forward
	in, out := s.bridge(down, up, false)
	f.in.Add(in)
	f.out.Add(out)
}

// ---------- local forwarding (direct-tcpip) ----------

// DirectTCPIP is the payload of a direct-tcpip channel open.
type DirectTCPIP struct {
	Host       string
	Port       uint32
	OriginHost string
	OriginPort uint32
}

func (s *Session) handleDirectTCPIP(nc ssh.NewChannel) {
	var m DirectTCPIP
	if err := ssh.Unmarshal(nc.ExtraData(), &m); err != nil || len(m.Host) > 255 || m.Port > 65535 {
		_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	dest := net.JoinHostPort(m.Host, strconv.Itoa(int(m.Port)))
	origin := net.JoinHostPort(m.OriginHost, strconv.Itoa(int(m.OriginPort)))
	dec := s.authorize(core.ActionLocalForward, dest)
	if !dec.Allowed {
		s.deny("local_forward", dec, map[string]any{"dest": dest})
		_ = nc.Reject(ssh.Prohibited, "port forwarding to "+dest+" is not allowed")
		return
	}
	started := s.deps.now()
	if err := s.event(audit.TForwardOpened, audit.SevInfo, audit.OutcomeSuccess, map[string]any{"kind": "local", "dest": dest, "origin": origin}); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "audit failure")
		return
	}
	up, upReqs, err := s.upstream.OpenChannel("direct-tcpip", nc.ExtraData())
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "target refused the connection")
		_ = s.audit(audit.TForwardClosed, audit.SevInfo, audit.OutcomeFailure, map[string]any{"kind": "local", "dest": dest, "error": sanitizeLine(err.Error())})
		return
	}
	down, downReqs, err := nc.Accept()
	if err != nil {
		_ = up.Close()
		return
	}
	go ssh.DiscardRequests(downReqs)
	go ssh.DiscardRequests(upReqs)
	out, in := s.bridge(down, up, true)
	_ = s.audit(audit.TForwardClosed, audit.SevInfo, audit.OutcomeSuccess, map[string]any{
		"kind": "local", "dest": dest, "bytes_out": out, "bytes_in": in, "duration_s": int64(s.deps.now().Sub(started).Seconds()),
	})
}

// bridge copies a↔b until both directions are done. It returns the bytes copied a→b and b→a.
// clientIsA marks which side is the client for idle tracking.
func (s *Session) bridge(a, b ssh.Channel, clientIsA bool) (ab, ba int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ab = s.copyCounting(b, a, clientIsA)
		_ = b.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		ba = s.copyCounting(a, b, !clientIsA)
		_ = a.CloseWrite()
	}()
	stop := make(chan struct{})
	go func() {
		select {
		case <-s.ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-stop:
		}
	}()
	wg.Wait()
	close(stop)
	_ = a.Close()
	_ = b.Close()
	return ab, ba
}

func (s *Session) copyCounting(dst io.Writer, src io.Reader, fromClient bool) int64 {
	buf := make([]byte, 32*1024)
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			if fromClient {
				s.touch()
			}
			if _, werr := dst.Write(buf[:k]); werr != nil {
				return n
			}
			n += int64(k)
		}
		if err != nil {
			return n
		}
	}
}

// ---------- agent forwarding ----------

func (s *Session) handleAgentChannel(nc ssh.NewChannel) {
	s.mu.Lock()
	dc := s.downConn
	s.mu.Unlock()
	if !s.agentFwd.Load() || dc == nil {
		_ = nc.Reject(ssh.Prohibited, "agent forwarding not enabled")
		return
	}
	if dec := s.authorize(core.ActionAgentForward, ""); !dec.Allowed {
		s.deny("agent", dec, nil)
		_ = nc.Reject(ssh.Prohibited, "denied by policy")
		return
	}
	if err := s.event(audit.TChannelOpened, audit.SevInfo, audit.OutcomeSuccess, map[string]any{"kind": "agent"}); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "audit failure")
		return
	}
	down, downReqs, err := dc.OpenChannel("auth-agent@openssh.com", nil)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "client refused")
		return
	}
	up, upReqs, err := nc.Accept()
	if err != nil {
		_ = down.Close()
		return
	}
	go ssh.DiscardRequests(downReqs)
	go ssh.DiscardRequests(upReqs)
	s.bridge(up, down, false)
}
