package server

import (
	"context"
	"io"

	"github.com/devpatf/ferret/internal/api"
	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/recording"
	"github.com/devpatf/ferret/internal/sshd"
)

// auditAdapter adapts *audit.Log to api.AuditLog (mirror types → audit types).
type auditAdapter struct{ *audit.Log }

var _ api.AuditLog = auditAdapter{}

func (a auditAdapter) Query(ctx context.Context, f api.AuditFilter) ([]audit.Event, string, error) {
	return a.Log.Query(ctx, audit.Filter{
		Types: f.Types, Actor: f.Actor, Target: f.Target, Session: f.Session, Severity: f.Severity,
		Outcome: f.Outcome, Q: f.Q, From: f.From, To: f.To, Cursor: f.Cursor, Limit: f.Limit,
	})
}

func (a auditAdapter) Status(ctx context.Context) (any, error) { return a.Log.Status(ctx) }

func (a auditAdapter) Verify(ctx context.Context, full bool) (any, error) {
	return a.Log.Verify(ctx, full)
}

func (a auditAdapter) Checkpoints(ctx context.Context, cursor string, limit int) ([]api.Checkpoint, string, error) {
	cps, next, err := a.Log.Checkpoints(ctx, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	out := make([]api.Checkpoint, len(cps))
	for i, c := range cps {
		out[i] = api.Checkpoint{Seq: c.Seq, Hash: c.Hash, TS: c.TS, Epoch: c.Epoch, KeyID: c.KeyID,
			Signature: c.Signature, Delivered: c.Delivered}
		if c.TSA != nil {
			out[i].TSA = &api.TSAInfo{URL: c.TSA.URL, Time: c.TSA.Time, Token: c.TSA.Token}
		}
	}
	return out, next, nil
}

func (a auditAdapter) Export(ctx context.Context, o api.ExportOptions, w io.Writer) error {
	return a.Log.Export(ctx, audit.ExportOptions{From: o.From, To: o.To, IncludeRecordings: o.IncludeRecordings, RecordingsDir: o.RecordingsDir}, w)
}

func (a auditAdapter) Sinks(ctx context.Context) (any, error) { return a.Log.Sinks(ctx) }

func (a auditAdapter) ConfigureSinks(ctx context.Context, cfg []api.SinkConfig) error {
	out := make([]audit.SinkConfig, len(cfg))
	for i, c := range cfg {
		out[i] = audit.SinkConfig{ID: c.ID, Kind: c.Kind, Name: c.Name, Required: c.Required, Enabled: c.Enabled, Options: c.Options}
	}
	return a.Log.ConfigureSinks(ctx, out)
}

// recordingAdapter adapts *recording.Store to api.Recordings.
type recordingAdapter struct{ *recording.Store }

var _ api.Recordings = recordingAdapter{}

func (r recordingAdapter) Info(ctx context.Context, id string) (any, error) {
	return r.Store.Info(ctx, id)
}

func (r recordingAdapter) Verify(ctx context.Context, id string) (any, error) {
	return r.Store.Verify(ctx, id)
}

func (r recordingAdapter) Search(ctx context.Context, q string, limit int) ([]api.SearchHit, error) {
	hits, err := r.Store.Search(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	out := make([]api.SearchHit, len(hits))
	for i, h := range hits {
		out[i] = api.SearchHit{RecordingID: h.RecordingID, SessionID: h.SessionID, Offset: h.Offset, Snippet: h.Snippet}
	}
	return out, nil
}

// testerAdapter adapts (*sshd.Server).TestTarget to api.TargetTester.
type testerAdapter struct{ *sshd.Server }

func (t testerAdapter) TestTarget(ctx context.Context, tg *core.Target) (*api.TargetTest, error) {
	res, err := t.Server.TestTarget(ctx, tg)
	if err != nil || res == nil {
		return nil, err
	}
	return &api.TargetTest{Reachable: res.Reachable, Error: res.Error, HostKeyType: res.HostKeyType,
		Fingerprint: res.Fingerprint, Randomart: res.Randomart, Pinned: res.Pinned, Mismatch: res.Mismatch,
		AuthOK: res.AuthOK, Banner: res.Banner}, nil
}
