package sshd

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/proxy"
)

const (
	pickerTimeout = 2 * time.Minute
	pickerMax     = 200
)

// pickerChan holds the client's session channel while the user selects a target.
type pickerChan struct {
	mu      sync.Mutex
	pty     *proxy.PtyRequest
	env     [][2]string
	handoff chan *ssh.Request
	started chan string
	done    chan struct{}
}

func (p *pickerChan) loop(reqs <-chan *ssh.Request) {
	sent := false
	for r := range reqs {
		p.mu.Lock()
		h := p.handoff
		p.mu.Unlock()
		if h != nil {
			h <- r
			continue
		}
		switch r.Type {
		case "pty-req":
			var pr proxy.PtyRequest
			if ssh.Unmarshal(r.Payload, &pr) != nil || pr.Cols > 10000 || pr.Rows > 10000 || len(pr.Term) > 64 {
				reply(r, false)
				continue
			}
			p.mu.Lock()
			p.pty = &pr
			p.mu.Unlock()
			reply(r, true)
		case "env":
			var e struct{ Name, Value string }
			if ssh.Unmarshal(r.Payload, &e) == nil && proxy.AllowedEnv(e.Name, e.Value) {
				p.mu.Lock()
				if len(p.env) < 32 {
					p.env = append(p.env, [2]string{e.Name, e.Value})
				}
				p.mu.Unlock()
				reply(r, true)
				continue
			}
			reply(r, false)
		case "window-change":
			var w struct{ Cols, Rows, W, H uint32 }
			if ssh.Unmarshal(r.Payload, &w) == nil && w.Cols <= 10000 && w.Rows <= 10000 {
				p.mu.Lock()
				if p.pty != nil {
					p.pty.Cols, p.pty.Rows = w.Cols, w.Rows
				}
				p.mu.Unlock()
			}
		case "shell", "exec", "subsystem":
			reply(r, !sent)
			if !sent {
				sent = true
				p.started <- r.Type
			}
		default:
			reply(r, false)
		}
	}
	p.mu.Lock()
	if p.handoff != nil {
		close(p.handoff)
	}
	close(p.done)
	p.mu.Unlock()
}

type pickEntry struct {
	target *core.Target
	logins []string
	note   string
}

// picker shows the targets the user may access and starts the selected session on this channel.
func (s *Server) picker(ctx context.Context, sc *ssh.ServerConn, nc ssh.NewChannel, st *connState) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	pc := &pickerChan{started: make(chan string, 1), done: make(chan struct{})}
	go pc.loop(reqs)
	handedOver := false
	defer func() {
		if !handedOver {
			_ = ch.Close()
		}
	}()
	timer := time.AfterFunc(pickerTimeout, func() { _ = ch.Close() })
	defer timer.Stop()
	var kind string
	select {
	case kind = <-pc.started:
	case <-pc.done:
		return
	case <-ctx.Done():
		return
	}
	pc.mu.Lock()
	pty := pc.pty
	pc.mu.Unlock()
	fail := func(msg string) {
		_, _ = ch.Stderr().Write([]byte(strings.ReplaceAll(msg, "\n", "\r\n") + "\r\n"))
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
	}
	if kind != "shell" || pty == nil {
		s.channelDeniedNoSession(ctx, st, kind, "no target selected")
		fail(fmt.Sprintf("Ferret: no target given. Use ssh -l <login>@<target> %s or ssh -J %s <login>@<target>%s", s.cfg.SSHHost(), s.cfg.SSHHost(), s.cfg.JumpSuffix))
		return
	}
	st.mu.Lock()
	id := st.id
	st.mu.Unlock()
	entries := s.pickEntries(ctx, id)
	if len(entries) == 0 {
		fail("Ferret: there are no targets you can access.")
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\r\nFerret: select a target (%s)\r\n\r\n", sanitize(id.UserName, 64))
	for i, e := range entries {
		fmt.Fprintf(&b, "  %3d  %-24s %s", i+1, e.target.Name, strings.Join(e.logins, ", "))
		if e.note != "" {
			fmt.Fprintf(&b, "  (%s)", e.note)
		}
		b.WriteString("\r\n")
	}
	_, _ = io.WriteString(ch, b.String())
	var target *core.Target
	var login string
	for attempt := 0; attempt < 5 && target == nil; attempt++ {
		_, _ = io.WriteString(ch, "\r\nEnter a number or [login@]target (q to quit): ")
		line, ok := readLine(ch, 128)
		if !ok {
			return
		}
		line = strings.TrimSpace(line)
		if line == "q" || line == "quit" || line == "exit" {
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		}
		if n, err := strconv.Atoi(line); err == nil && n >= 1 && n <= len(entries) {
			target = entries[n-1].target
			continue
		}
		u, err := ParseUsername(line, s.cfg.JumpSuffix)
		if err != nil || u.Target == "" {
			_, _ = io.WriteString(ch, "\r\ninvalid selection\r\n")
			continue
		}
		for _, e := range entries {
			if e.target.Name == u.Target {
				target, login = e.target, u.Login
			}
		}
		if target == nil {
			_, _ = io.WriteString(ch, "\r\nunknown target\r\n")
		}
	}
	if target == nil {
		return
	}
	_, _ = io.WriteString(ch, "\r\n")
	timer.Stop()
	pc.mu.Lock()
	ptyCopy := *pc.pty
	env := append([][2]string(nil), pc.env...)
	pc.mu.Unlock()
	sess, msg := s.startSession(ctx, st, target, login, core.ViaDirect, sanitize(string(sc.ClientVersion()), 255), false,
		proxy.Params{Term: ptyCopy.Term, Cols: int(ptyCopy.Cols), Rows: int(ptyCopy.Rows)})
	if sess == nil {
		fail(msg)
		return
	}
	handoff := make(chan *ssh.Request)
	pc.mu.Lock()
	select {
	case <-pc.done:
		// the client went away meanwhile
		pc.mu.Unlock()
		close(handoff)
	default:
		pc.handoff = handoff
		pc.mu.Unlock()
	}
	handedOver = true
	sess.Adopt(sc, ch, handoff, &ptyCopy, env)
}

func (s *Server) pickEntries(ctx context.Context, id *core.Identity) []pickEntry {
	targets, err := s.o.Store.ListTargets(ctx)
	if err != nil {
		return nil
	}
	var out []pickEntry
	for _, t := range targets {
		if !t.Enabled || len(out) >= pickerMax {
			continue
		}
		logins, err := s.o.Authz.Logins(ctx, id, t)
		if err != nil || len(logins) == 0 {
			continue
		}
		var concrete []string
		for _, l := range logins {
			if l != "*" {
				concrete = append(concrete, l)
			}
		}
		if len(concrete) == 0 {
			continue
		}
		dec, err := s.deps.Authorize(ctx, id, nil, t, concrete[0], core.ActionConnect, "")
		if err != nil {
			continue
		}
		e := pickEntry{target: t, logins: concrete}
		switch {
		case dec.Allowed && dec.RequireConfirm:
			e.note = "use ssh -l login@target: confirmation required"
		case dec.Allowed:
		case dec.NeedsApproval != nil:
			e.note = "approval required"
		case dec.NeedsMFA:
			e.note = "MFA required"
		default:
			continue
		}
		out = append(out, e)
	}
	return out
}

// readLine reads one line of terminal input with local echo and basic editing.
func readLine(ch ssh.Channel, max int) (string, bool) {
	var line []byte
	buf := make([]byte, 64)
	esc := 0
	for {
		n, err := ch.Read(buf)
		for _, c := range buf[:n] {
			switch {
			case esc > 0:
				// skip escape sequences (arrow keys …): ESC [ <params> <final>
				if esc == 1 && c != '[' && c != 'O' {
					esc = 0
				} else if esc > 1 && c >= 0x40 && c <= 0x7e {
					esc = 0
				} else {
					esc++
				}
			case c == 0x1b:
				esc = 1
			case c == '\r' || c == '\n':
				return string(line), true
			case c == 0x03 || c == 0x04:
				return "", false
			case c == 0x7f || c == 0x08:
				if len(line) > 0 {
					line = line[:len(line)-1]
					_, _ = ch.Write([]byte("\b \b"))
				}
			case c >= 0x20 && c < 0x7f:
				if len(line) < max {
					line = append(line, c)
					_, _ = ch.Write([]byte{c})
				}
			}
		}
		if err != nil {
			return "", false
		}
	}
}
