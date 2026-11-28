package proxy

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

// terminal is the web terminal's view of a session: a single PTY shell channel.
type terminal struct {
	s      *Session
	up     ssh.Channel
	pr     *io.PipeReader
	pw     *io.PipeWriter
	wmu    sync.Mutex
	once   sync.Once
	closed chan struct{}
}

var _ core.Terminal = (*terminal)(nil)

// OpenTerminal opens an interactive PTY shell for the web terminal. The session ends when the
// terminal is closed or the shell exits.
func (s *Session) OpenTerminal(term string, cols, rows int) (core.Terminal, error) {
	dec := s.authorize(core.ActionShell, "")
	if !dec.Allowed {
		s.deny(kindShell, dec, map[string]any{"via": "web"})
		s.finish("shell denied")
		return nil, errors.New("shell access denied: " + strings.Join(dec.Reasons, "; "))
	}
	if term == "" {
		term = "xterm-256color"
	}
	if cols <= 0 || rows <= 0 || cols > 10000 || rows > 10000 {
		cols, rows = 80, 24
	}
	if err := s.event(audit.TChannelOpened, audit.SevInfo, audit.OutcomeSuccess, map[string]any{"kind": kindShell, "pty": true, "term": term}); err != nil {
		s.finish("audit failure")
		return nil, err
	}
	up, upReqs, err := s.upstream.OpenChannel("session", nil)
	if err != nil {
		s.finish("target refused session")
		return nil, err
	}
	pty := PtyRequest{Term: term, Cols: uint32(cols), Rows: uint32(rows)}
	if ok, err := up.SendRequest("pty-req", true, ssh.Marshal(pty)); err != nil || !ok {
		_ = up.Close()
		s.finish("target refused pty")
		return nil, errors.New("target refused the pty")
	}
	if err := s.rec.Resize(cols, rows); err != nil {
		_ = up.Close()
		s.kill("recording failure")
		s.finish("recording failure")
		return nil, err
	}
	if ok, err := up.SendRequest("shell", true, nil); err != nil || !ok {
		_ = up.Close()
		s.finish("target refused shell")
		return nil, errors.New("target refused the shell")
	}
	pr, pw := io.Pipe()
	t := &terminal{s: s, up: up, pr: pr, pw: pw, closed: make(chan struct{})}
	s.addNotifier(t)
	var pumps sync.WaitGroup
	pumps.Add(2)
	copyOut := func(src io.Reader) {
		defer pumps.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if s.recordingFull() {
					if rerr := s.rec.Output(buf[:n]); rerr != nil {
						s.kill("recording failure")
						return
					}
					s.fanout.Publish(buf[:n])
				}
				t.wmu.Lock()
				_, werr := pw.Write(buf[:n])
				t.wmu.Unlock()
				if werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go copyOut(up)
	go copyOut(up.Stderr())
	go func() {
		for req := range upReqs {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
		pumps.Wait()
		_ = pw.Close()
		s.removeNotifier(t)
		s.finish("shell exited")
	}()
	go func() {
		select {
		case <-s.done:
			// give the termination message a moment to be read, then close
			time.AfterFunc(time.Second, func() { _ = pw.Close() })
			_ = up.Close()
		case <-t.closed:
		}
	}()
	return t, nil
}

func (t *terminal) notify(msg string) {
	done := make(chan struct{})
	go func() {
		t.wmu.Lock()
		_, _ = t.pw.Write([]byte(msg))
		t.wmu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func (t *terminal) Read(p []byte) (int, error) { return t.pr.Read(p) }

func (t *terminal) Write(p []byte) (int, error) {
	select {
	case <-t.s.done:
		return 0, net.ErrClosed
	default:
	}
	t.s.touch()
	if t.s.recordingFull() {
		if err := t.s.rec.Input(p); err != nil {
			t.s.kill("recording failure")
			return 0, err
		}
	}
	return t.up.Write(p)
}

func (t *terminal) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 10000 || rows > 10000 {
		return errors.New("invalid size")
	}
	t.s.touch()
	if _, err := t.up.SendRequest("window-change", false, ssh.Marshal(windowChange{Cols: uint32(cols), Rows: uint32(rows)})); err != nil {
		return err
	}
	if err := t.s.rec.Resize(cols, rows); err != nil {
		t.s.kill("recording failure")
		return err
	}
	return nil
}

func (t *terminal) SessionID() string { return t.s.info.ID }

func (t *terminal) Close() error {
	t.once.Do(func() {
		close(t.closed)
		_ = t.up.Close()
		_ = t.pr.Close()
		t.s.removeNotifier(t)
		t.s.finish("closed by user")
	})
	return nil
}
