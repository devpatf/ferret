package proxy

import (
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

// PtyRequest is the payload of a pty-req channel request (RFC 4254 §6.2).
type PtyRequest struct {
	Term     string
	Cols     uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
	Modes    string
}

type windowChange struct {
	Cols     uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
}

type envRequest struct {
	Name  string
	Value string
}

type execRequest struct{ Command string }

type subsystemRequest struct{ Name string }

// AllowedEnv reports whether an environment variable may be passed to the target.
func AllowedEnv(name, value string) bool {
	if len(name) == 0 || len(name) > 64 || len(value) > 1024 || strings.ContainsAny(value, "\x00\n\r") {
		return false
	}
	for i, r := range name {
		if !(r >= 'A' && r <= 'Z' || r == '_' || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return name == "TERM" || name == "LANG" || strings.HasPrefix(name, "LC_")
}

// Channel kinds.
const (
	kindShell = "shell"
	kindExec  = "exec"
	kindSFTP  = "sftp"
)

// sessionChan bridges one "session" channel.
type sessionChan struct {
	s      *Session
	down   ssh.Channel
	up     ssh.Channel
	upReqs <-chan *ssh.Request

	mu      sync.Mutex
	pty     *PtyRequest
	kind    string
	started bool
	closing bool // no more pumps may start
	command string

	sftp      *sftpParser
	sftpOut   sync.Mutex // serialises SFTP packets to the client (target answers and Ferret's own)
	scp       *scpParser
	execLeft  atomic.Int64 // remaining exec output capture budget
	truncated atomic.Bool
	reqMu     sync.Mutex     // held while a client request is handled
	inPump    sync.WaitGroup // client → target
	outPumps  sync.WaitGroup // target stdout/stderr → client
	upDone    chan struct{}
	notifyMu  sync.Mutex
}

func (s *Session) handleSession(nc ssh.NewChannel) {
	sc, err := s.newSessionChan(nil)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "target refused the session")
		return
	}
	down, downReqs, err := nc.Accept()
	if err != nil {
		_ = sc.up.Close()
		return
	}
	sc.down = down
	sc.run(downReqs)
}

// newSessionChan opens the upstream session channel. down may be set later.
func (s *Session) newSessionChan(down ssh.Channel) (*sessionChan, error) {
	up, upReqs, err := s.upstream.OpenChannel("session", nil)
	if err != nil {
		return nil, err
	}
	return &sessionChan{s: s, down: down, up: up, upReqs: upReqs, upDone: make(chan struct{})}, nil
}

func (c *sessionChan) notify(msg string) {
	c.notifyMu.Lock()
	defer c.notifyMu.Unlock()
	_, _ = c.down.Stderr().Write([]byte(msg))
}

// run handles client requests until the channel closes, then tears down both sides.
func (c *sessionChan) run(downReqs <-chan *ssh.Request) {
	c.s.addNotifier(c)
	defer c.s.removeNotifier(c)
	go c.upstreamRequests()
	stop := make(chan struct{})
	go func() {
		select {
		case <-c.s.ctx.Done():
			_ = c.down.Close()
			_ = c.up.Close()
		case <-c.upDone:
			// target finished the channel: deliver the remaining output, then close
			c.mu.Lock()
			c.closing = true
			c.mu.Unlock()
			c.outPumps.Wait()
			c.reqMu.Lock() // let an in-flight request get its reply first
			_ = c.down.Close()
			c.reqMu.Unlock()
		case <-stop:
		}
	}()
	for req := range downReqs {
		c.s.touch()
		c.reqMu.Lock()
		c.handle(req)
		c.reqMu.Unlock()
	}
	close(stop)
	c.mu.Lock()
	c.closing = true
	c.mu.Unlock()
	_ = c.up.Close()
	c.inPump.Wait()
	c.outPumps.Wait()
	_ = c.down.Close()
	if c.sftp != nil {
		c.sftp.finish()
	}
	if c.scp != nil {
		c.scp.finish()
	}
}

// upstreamRequests forwards exit-status/exit-signal/eow from the target to the client.
func (c *sessionChan) upstreamRequests() {
	defer close(c.upDone)
	for req := range c.upReqs {
		switch req.Type {
		case "exit-status", "exit-signal", "eow@openssh.com":
			if req.Type == "exit-status" && len(req.Payload) == 4 {
				c.recordExit(req.Payload)
			}
			_, _ = c.down.SendRequest(req.Type, false, req.Payload)
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (c *sessionChan) recordExit(payload []byte) {
	var m struct{ Status uint32 }
	if ssh.Unmarshal(payload, &m) == nil {
		c.mu.Lock()
		kind := c.kind
		c.mu.Unlock()
		if kind != "" {
			_ = c.s.rec.Event("exit", map[string]any{"kind": kind, "status": m.Status})
		}
	}
}

func reply(req *ssh.Request, ok bool) {
	if req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

func (c *sessionChan) forward(req *ssh.Request) bool {
	ok, err := c.up.SendRequest(req.Type, req.WantReply, req.Payload)
	if err != nil {
		return false
	}
	return ok || !req.WantReply
}

func (c *sessionChan) handle(req *ssh.Request) {
	c.mu.Lock()
	started := c.started
	c.mu.Unlock()
	switch req.Type {
	case "pty-req":
		var p PtyRequest
		if started || ssh.Unmarshal(req.Payload, &p) != nil || p.Cols > 10000 || p.Rows > 10000 || len(p.Term) > 64 {
			reply(req, false)
			return
		}
		ok := c.forward(req)
		if ok {
			c.mu.Lock()
			c.pty = &p
			c.mu.Unlock()
			if err := c.s.rec.Resize(int(p.Cols), int(p.Rows)); err != nil {
				c.s.kill("recording failure")
			}
		}
		reply(req, ok)
	case "env":
		var e envRequest
		if ssh.Unmarshal(req.Payload, &e) != nil || !AllowedEnv(e.Name, e.Value) {
			reply(req, false)
			return
		}
		reply(req, c.forward(req))
	case "window-change":
		var w windowChange
		if ssh.Unmarshal(req.Payload, &w) != nil || w.Cols > 10000 || w.Rows > 10000 {
			return
		}
		_, _ = c.up.SendRequest("window-change", false, req.Payload)
		c.mu.Lock()
		hasPty := c.pty != nil
		if hasPty {
			c.pty.Cols, c.pty.Rows = w.Cols, w.Rows
		}
		c.mu.Unlock()
		if hasPty {
			if err := c.s.rec.Resize(int(w.Cols), int(w.Rows)); err != nil {
				c.s.kill("recording failure")
			}
		}
	case "signal":
		var sig struct{ Name string }
		if ssh.Unmarshal(req.Payload, &sig) == nil && len(sig.Name) < 32 {
			_, _ = c.up.SendRequest("signal", false, req.Payload)
		}
	case "break":
		reply(req, c.forward(req))
	case "shell":
		if started {
			reply(req, false)
			return
		}
		c.startShell(req)
	case "exec":
		var e execRequest
		if started || ssh.Unmarshal(req.Payload, &e) != nil {
			reply(req, false)
			return
		}
		c.startExec(req, e.Command)
	case "subsystem":
		var sub subsystemRequest
		if started || ssh.Unmarshal(req.Payload, &sub) != nil {
			reply(req, false)
			return
		}
		c.startSubsystem(req, sub.Name)
	case "x11-req":
		c.s.deny("x11", &core.Decision{Reasons: []string{"X11 forwarding is never allowed"}}, nil)
		reply(req, false)
	case "auth-agent-req@openssh.com":
		dec := c.s.authorize(core.ActionAgentForward, "")
		if !dec.Allowed {
			c.s.deny("agent", dec, nil)
			reply(req, false)
			return
		}
		ok := c.forward(req)
		if ok {
			if err := c.s.event(audit.TChannelOpened, audit.SevInfo, audit.OutcomeSuccess, map[string]any{"kind": "agent_forward"}); err != nil {
				reply(req, false)
				return
			}
			c.s.agentFwd.Store(true)
		}
		reply(req, ok)
	default:
		reply(req, false)
	}
}

func (c *sessionChan) refuse(req *ssh.Request, kind string, dec *core.Decision, extra map[string]any) {
	c.s.deny(kind, dec, extra)
	msg := "ferret: " + kind + " is not allowed"
	if dec != nil && len(dec.Reasons) > 0 {
		msg += ": " + sanitizeLine(strings.Join(dec.Reasons, "; "))
	}
	c.notify(msg + "\r\n")
	reply(req, false)
}

func (c *sessionChan) startShell(req *ssh.Request) {
	dec := c.s.authorize(core.ActionShell, "")
	if !dec.Allowed {
		c.refuse(req, kindShell, dec, nil)
		return
	}
	c.mu.Lock()
	pty := c.pty
	c.mu.Unlock()
	data := map[string]any{"kind": kindShell, "pty": pty != nil}
	if pty != nil {
		data["term"] = pty.Term
	}
	if err := c.s.event(audit.TChannelOpened, audit.SevInfo, audit.OutcomeSuccess, data); err != nil {
		reply(req, false)
		return
	}
	// The pumps run before the request is forwarded: a fast target may answer and close the
	// channel immediately.
	c.begin(kindShell, "")
	reply(req, c.forward(req))
}

func (c *sessionChan) startExec(req *ssh.Request, command string) {
	dec := c.s.authorize(core.ActionExec, "")
	data := map[string]any{"command": command}
	scpInfo := parseSCP(command)
	if scpInfo != nil {
		data["scp"] = map[string]any{"direction": scpInfo.direction, "paths": scpInfo.paths}
	}
	if !dec.Allowed {
		c.refuse(req, kindExec, dec, map[string]any{"command": command})
		return
	}
	c.mu.Lock()
	data["pty"] = c.pty != nil
	c.mu.Unlock()
	// The command is audited exactly, before it runs.
	if err := c.s.event(audit.TExec, audit.SevInfo, audit.OutcomeSuccess, data); err != nil {
		reply(req, false)
		return
	}
	if scpInfo != nil {
		c.scp = newSCPParser(c.s, scpInfo)
	}
	c.execLeft.Store(int64(c.s.p.Decision.Recording.CaptureExecOutput))
	c.begin(kindExec, command)
	reply(req, c.forward(req))
}

func (c *sessionChan) startSubsystem(req *ssh.Request, name string) {
	if name != "sftp" {
		c.refuse(req, "subsystem", &core.Decision{Reasons: []string{"subsystem " + sanitizeLine(name) + " is not supported"}}, map[string]any{"subsystem": name})
		return
	}
	dec := c.s.authorize(core.ActionSFTP, "")
	if !dec.Allowed {
		c.refuse(req, kindSFTP, dec, nil)
		return
	}
	if err := c.s.event(audit.TChannelOpened, audit.SevInfo, audit.OutcomeSuccess, map[string]any{"kind": kindSFTP}); err != nil {
		reply(req, false)
		return
	}
	c.sftp = newSFTPParser(func(data map[string]any) error {
		return c.s.event(audit.TSFTPOp, audit.SevInfo, opOutcome(data), data)
	})
	c.begin(kindSFTP, "")
	reply(req, c.forward(req))
}

// adopt continues a channel whose shell request was already accepted by the target picker.
func (c *sessionChan) adopt(pty *PtyRequest, env [][2]string) {
	for _, kv := range env {
		if AllowedEnv(kv[0], kv[1]) {
			_, _ = c.up.SendRequest("env", true, ssh.Marshal(envRequest{kv[0], kv[1]}))
		}
	}
	if pty != nil {
		if ok, _ := c.up.SendRequest("pty-req", true, ssh.Marshal(pty)); ok {
			p := *pty
			c.pty = &p
			_ = c.s.rec.Resize(int(p.Cols), int(p.Rows))
		}
	}
	dec := c.s.authorize(core.ActionShell, "")
	if !dec.Allowed {
		c.s.deny(kindShell, dec, nil)
		c.notify("ferret: shell is not allowed: " + sanitizeLine(strings.Join(dec.Reasons, "; ")) + "\r\n")
		_, _ = c.down.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
		_ = c.up.Close()
		_ = c.down.Close()
		return
	}
	data := map[string]any{"kind": kindShell, "pty": c.pty != nil, "picker": true}
	if err := c.s.event(audit.TChannelOpened, audit.SevInfo, audit.OutcomeSuccess, data); err != nil {
		return
	}
	c.begin(kindShell, "")
	if ok, err := c.up.SendRequest("shell", true, nil); err != nil || !ok {
		c.notify("ferret: the target refused the shell\r\n")
		_ = c.up.Close()
		_ = c.down.Close()
	}
}

// begin starts the data pumps for the channel's kind.
func (c *sessionChan) begin(kind, command string) {
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return
	}
	c.started, c.kind, c.command = true, kind, command
	interactive := c.pty != nil
	c.inPump.Add(1)
	c.outPumps.Add(2)
	c.mu.Unlock()
	if c.sftp != nil {
		c.beginSFTP()
		return
	}
	go func() { // client → target
		defer c.inPump.Done()
		c.pump(c.up, c.down, func(p []byte) error {
			switch {
			case c.scp != nil:
				c.scp.client(p)
			case interactive && c.s.recordingFull():
				if err := c.s.rec.Input(p); err != nil {
					c.s.kill("recording failure")
					return err
				}
			}
			return nil
		}, true)
		_ = c.up.CloseWrite()
	}()
	out := func(p []byte) error {
		if c.scp != nil {
			c.scp.server(p)
		}
		return c.output(p, kind, interactive)
	}
	// EOF to the client only after stdout and stderr are both drained (CloseWrite must not race
	// with a pending extended-data write).
	var outLeft atomic.Int32
	outLeft.Store(2)
	outDone := func() {
		if outLeft.Add(-1) == 0 {
			_ = c.down.CloseWrite()
		}
		c.outPumps.Done()
	}
	go func() { // target stdout → client
		defer outDone()
		c.pump(c.down, c.up, out, false)
	}()
	go func() { // target stderr → client
		defer outDone()
		c.pump(c.down.Stderr(), c.up.Stderr(), func(p []byte) error {
			return c.output(p, kind, interactive)
		}, false)
	}()
}

// beginSFTP starts the pumps of an SFTP channel. Both directions go through the parser, which
// passes on complete packets only; requests it refuses are answered by Ferret, so writes to the
// client are serialised per packet.
func (c *sessionChan) beginSFTP() {
	toClient := func(b []byte) error {
		c.sftpOut.Lock()
		defer c.sftpOut.Unlock()
		_, err := c.down.Write(b)
		return err
	}
	go func() { // client → target
		defer c.inPump.Done()
		c.sftpPump(c.down, func(p []byte) error {
			c.s.touch()
			fwd, reply, err := c.sftp.feedClient(p)
			if err != nil {
				return err
			}
			if len(reply) > 0 {
				if err := toClient(reply); err != nil {
					return err
				}
			}
			if len(fwd) > 0 {
				_, err = c.up.Write(fwd)
			}
			return err
		})
		_ = c.up.CloseWrite()
	}()
	var outLeft atomic.Int32
	outLeft.Store(2)
	outDone := func() {
		if outLeft.Add(-1) == 0 {
			_ = c.down.CloseWrite()
		}
		c.outPumps.Done()
	}
	go func() { // target stdout → client
		defer outDone()
		c.sftpPump(c.up, func(p []byte) error {
			fwd, err := c.sftp.feedServer(p)
			if err == nil && len(fwd) > 0 {
				err = toClient(fwd)
			}
			return err
		})
	}()
	go func() { // target stderr → client (not part of the protocol)
		defer outDone()
		c.pump(c.down.Stderr(), c.up.Stderr(), nil, false)
	}()
}

// sftpPump reads src and hands every chunk to feed until either fails. A protocol violation ends
// the whole session (fail closed) after it was audited.
func (c *sessionChan) sftpPump(src io.Reader, feed func([]byte) error) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if ferr := feed(buf[:n]); ferr != nil {
				if errors.Is(ferr, errSFTPProtocol) {
					c.sftpViolation(ferr)
				}
				_ = c.down.Close()
				_ = c.up.Close()
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (c *sessionChan) sftpViolation(err error) {
	c.s.deps.log().Warn("sftp protocol violation", "session", c.s.info.ID, "err", err)
	if c.s.event(audit.TSFTPOp, audit.SevWarning, audit.OutcomeDenied, map[string]any{"op": "protocol_violation", "reason": err.Error()}) == nil {
		c.s.kill("SFTP protocol violation")
	}
}

// output records terminal/exec output (bounded for exec) and feeds live viewers.
func (c *sessionChan) output(p []byte, kind string, interactive bool) error {
	if !c.s.recordingFull() {
		return nil
	}
	rec := p
	if kind == kindExec {
		left := c.execLeft.Load()
		if left <= 0 {
			if !c.truncated.Swap(true) {
				_ = c.s.rec.Event("exec.output_truncated", map[string]any{"limit": int64(c.s.p.Decision.Recording.CaptureExecOutput)})
			}
			rec = nil
		} else if int64(len(rec)) > left {
			rec = rec[:left]
		}
		c.execLeft.Add(-int64(len(rec)))
	}
	if len(rec) > 0 {
		if err := c.s.rec.Output(rec); err != nil {
			c.s.kill("recording failure")
			return err
		}
	}
	if kind == kindShell || interactive {
		c.s.fanout.Publish(p)
	}
	return nil
}

var errTap = errors.New("tap failed")

// pump copies src → dst, passing each chunk through tap first (tap errors stop the copy).
func (c *sessionChan) pump(dst io.Writer, src io.Reader, tap func([]byte) error, fromClient bool) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if fromClient {
				c.s.touch()
			}
			if tap != nil {
				if terr := tap(buf[:n]); terr != nil {
					c.s.deps.log().Warn("session channel stopped", "session", c.s.info.ID, "err", terr)
					_ = c.down.Close()
					_ = c.up.Close()
					return
				}
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func opOutcome(data map[string]any) string {
	if o, ok := data["outcome"].(string); ok && o != "" {
		return o
	}
	return audit.OutcomeSuccess
}
