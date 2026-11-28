package sshd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/proxy"
)

// OpenTerminal opens an interactive shell for the web terminal (via=web). It runs through the
// same policy, recording, audit and live registry path as SSH sessions.
func (s *Server) OpenTerminal(ctx context.Context, id *core.Identity, target, login string, cols, rows int) (core.Terminal, error) {
	if id == nil || id.UserID == "" {
		return nil, errors.New("not authenticated")
	}
	name := strings.ToLower(strings.TrimSpace(target))
	if !ValidTargetName(name) {
		return nil, errors.New("invalid target")
	}
	t, err := s.o.Store.GetTargetByName(ctx, name)
	if err != nil {
		s.denyEvent(ctx, id, &core.Target{Name: name}, login, core.ViaWeb, "unknown target")
		return nil, fmt.Errorf("access to %s denied (unknown target or no access)", name)
	}
	st := &connState{srv: s, ip: id.SourceIP, ctx: ctx, id: id, reported: map[string]bool{}}
	// Per-connection confirmations are only implemented for SSH clients (fail closed).
	if l, err := s.resolveLogin(ctx, id, nil, t, login); err == nil {
		if dec, err := s.deps.Authorize(ctx, id, nil, t, l, core.ActionConnect, ""); err == nil && dec.Allowed && dec.RequireConfirm {
			s.denyEvent(ctx, id, t, l, core.ViaWeb, "per-connection confirmation required")
			return nil, fmt.Errorf("access to %s@%s requires a per-connection confirmation; use an SSH client", l, t.Name)
		}
	}
	sess, msg := s.startSession(ctx, st, t, login, core.ViaWeb, "ferret-web", false,
		proxy.Params{Term: "xterm-256color", Cols: cols, Rows: rows})
	if sess == nil {
		return nil, errors.New(strings.TrimPrefix(msg, "Ferret: "))
	}
	return sess.OpenTerminal("xterm-256color", cols, rows)
}

// TargetTest is the result of a connection test (contracts §4.4).
type TargetTest struct {
	Reachable   bool   `json:"reachable"`
	Error       string `json:"error,omitempty"`
	HostKeyType string `json:"host_key_type"`
	Fingerprint string `json:"fingerprint"`
	Randomart   string `json:"randomart"`
	Pinned      bool   `json:"pinned"`
	Mismatch    bool   `json:"mismatch"`
	AuthOK      *bool  `json:"auth_ok,omitempty"`
	Banner      string `json:"banner,omitempty"`
}

// TestTarget connects to a target and reports its host key (for pinning). It does not
// authenticate; see TestTargetLogin.
func (s *Server) TestTarget(ctx context.Context, t *core.Target) (*TargetTest, error) {
	return s.TestTargetLogin(ctx, t, "")
}

// TestTargetLogin is TestTarget plus an authentication attempt as login, which is only made if
// the target's host key is already trusted (pinned or certified).
func (s *Server) TestTargetLogin(ctx context.Context, t *core.Target, login string) (*TargetTest, error) {
	if t == nil {
		return nil, errors.New("no target")
	}
	if login != "" && !policy.ValidLogin(login) {
		return nil, errors.New("invalid login")
	}
	r := s.conn.Probe(ctx, t, login, "probe:"+ids.New(ids.Session))
	return &TargetTest{
		Reachable: r.Reachable, Error: r.Error, HostKeyType: r.HostKeyType, Fingerprint: r.Fingerprint,
		Randomart: r.Randomart, Pinned: r.Pinned, Mismatch: r.Mismatch, AuthOK: r.AuthOK, Banner: r.Banner,
	}, nil
}
