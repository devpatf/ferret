package recording

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/devpatf/ferret/internal/audit"
)

// Verification states (VerifyResult.Status).
const (
	// StatusSealed: the chunk chains are intact and equal the recording.sealed event in the
	// audit chain (OK).
	StatusSealed = "sealed"
	// StatusPartial: not sealed (still running or crashed); the chunks up to the latest
	// recording.checkpoint match it, anything after it is unprotected (not OK).
	StatusPartial = "partial"
	// StatusUnverified: the chunk chains are consistent with the (unauthenticated) manifest but no
	// audit event anchors them (not OK).
	StatusUnverified = "unverified"
	// StatusFailed: a chunk chain is broken or differs from its audit anchor (not OK).
	StatusFailed = "failed"
	// StatusUnanchored is reported by VerifyDir, which checks the chunk chains only.
	StatusUnanchored = "unanchored"
)

// AnchorSource looks up the audit events that anchor a recording: its recording.checkpoint and
// recording.sealed events, oldest first. *audit.Log implements it (contracts §4.2).
type AnchorSource interface {
	RecordingAnchors(ctx context.Context, recordingID string) ([]audit.Event, error)
}

// Anchor is the state of a recording as recorded by a recording.checkpoint or recording.sealed
// event (docs/audit-format.md §10.4).
type Anchor struct {
	Type        string // audit.TRecCheckpoint or audit.TRecSealed
	Seq         int64  // audit seq of the event
	RecordingID string
	Session     string
	Head        string // cast head
	EventsHead  string
	Chunks      int // cast chunks
	EventChunks int
	Bytes       int64 // cast bytes
	EventBytes  int64
}

func num(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int:
		return int64(x)
	case int64:
		return x
	case json.Number:
		n, _ := x.Int64()
		return n
	}
	return -1
}

// AnchorFromEvent converts a recording.checkpoint / recording.sealed event.
func AnchorFromEvent(e audit.Event) (Anchor, bool) {
	if (e.Type != audit.TRecCheckpoint && e.Type != audit.TRecSealed) || e.Subject == nil {
		return Anchor{}, false
	}
	a := Anchor{Type: e.Type, Seq: e.Seq, RecordingID: e.Subject.ID, Session: e.Session,
		Chunks: int(num(e.Data["chunks"])), EventChunks: int(num(e.Data["event_chunks"])),
		Bytes: num(e.Data["bytes"]), EventBytes: num(e.Data["event_bytes"])}
	a.Head, _ = e.Data["head"].(string)
	a.EventsHead, _ = e.Data["events_head"].(string)
	return a, true
}

// AnchorFromSeal converts the recording.sealed summary collected by the audit verifier.
func AnchorFromSeal(id string, s audit.RecSeal) Anchor {
	return Anchor{Type: audit.TRecSealed, Seq: s.Seq, RecordingID: id, Session: s.Session, Head: s.Head, EventsHead: s.EventsHead,
		Chunks: s.Chunks, EventChunks: s.EventChunks, Bytes: s.Bytes, EventBytes: s.EventBytes}
}

// trackPrefixHead returns the head after the first n chunks of a track (genesis for n = 0).
func trackPrefixHead(t *TrackManifest, n int) (string, bool) {
	if n < 0 || n > len(t.Chunks) {
		return "", false
	}
	if n == 0 {
		return t.Genesis, true
	}
	return t.Chunks[n-1].Head, true
}

// checkAnchors compares a recording whose chunk chains were verified (res.OK) with its audit
// anchors and sets res.OK, Status, SealedSeq, AnchorSeq and Error. The manifest is never trusted
// for the result: SealedSeq comes from the audit event.
func checkAnchors(res *VerifyResult, m *Manifest, anchors []Anchor) {
	res.SealedSeq, res.AnchorSeq = 0, 0
	if !res.OK {
		res.Status = StatusFailed
		return
	}
	res.OK = false
	var sealed []Anchor
	var last *Anchor
	for i := range anchors {
		a := anchors[i]
		if a.RecordingID != m.ID || (a.Session != "" && a.Session != m.SessionID) {
			res.Status, res.Error = StatusFailed, fmt.Sprintf("audit event at seq %d belongs to another recording or session", a.Seq)
			return
		}
		switch a.Type {
		case audit.TRecSealed:
			sealed = append(sealed, a)
		case audit.TRecCheckpoint:
			last = &anchors[i]
		}
	}
	switch {
	case len(sealed) > 1:
		res.Status, res.Error = StatusFailed, fmt.Sprintf("the audit chain holds %d recording.sealed events for this recording", len(sealed))
	case len(sealed) == 1:
		a := sealed[0]
		switch {
		case !equalHex(a.Head, m.Cast.Head) || !equalHex(a.EventsHead, m.Events.Head):
			res.Status, res.Error = StatusFailed, fmt.Sprintf("content differs from the recording.sealed event at seq %d (chain heads differ: chunks replaced or removed)", a.Seq)
		case a.Chunks != len(m.Cast.Chunks) || a.EventChunks != len(m.Events.Chunks) || a.Bytes != m.Cast.Bytes || a.EventBytes != m.Events.Bytes:
			res.Status, res.Error = StatusFailed, fmt.Sprintf("chunk count or size differs from the recording.sealed event at seq %d", a.Seq)
		case m.SealedSeq != 0 && m.SealedSeq != a.Seq:
			res.Status, res.Error = StatusFailed, fmt.Sprintf("the manifest claims sealed_seq %d, the audit chain sealed it at seq %d", m.SealedSeq, a.Seq)
		default:
			res.OK, res.Status, res.SealedSeq, res.AnchorSeq, res.Error = true, StatusSealed, a.Seq, a.Seq, ""
		}
	case last != nil:
		a := *last
		ch, ok1 := trackPrefixHead(&m.Cast, a.Chunks)
		eh, ok2 := trackPrefixHead(&m.Events, a.EventChunks)
		if !ok1 || !ok2 || !equalHex(ch, a.Head) || !equalHex(eh, a.EventsHead) {
			res.Status, res.Error = StatusFailed, fmt.Sprintf("content differs from the recording.checkpoint event at seq %d (chunks replaced or removed)", a.Seq)
			return
		}
		res.Status, res.AnchorSeq = StatusPartial, a.Seq
		res.Error = fmt.Sprintf("not sealed: cast chunks 1–%d and event chunks 1–%d are anchored by the recording.checkpoint at seq %d, later content is not",
			a.Chunks, a.EventChunks, a.Seq)
	default:
		res.Status = StatusUnverified
		res.Error = "no recording.checkpoint or recording.sealed event in the audit chain anchors this recording"
		if m.Sealed {
			res.Error = fmt.Sprintf("the manifest claims a seal at seq %d, but the audit chain holds no recording.sealed event for it (pruned or forged)", m.SealedSeq)
		}
	}
}

// VerifyAnchored verifies a recording directory offline against the given audit anchors (for
// example from a verified audit bundle): chunk chains as VerifyDir, then the heads, chunk counts
// and sizes against the recording.sealed event (or the latest recording.checkpoint).
func VerifyAnchored(dir string, anchors []Anchor) (*VerifyResult, *Manifest, error) {
	res, m, err := VerifyDir(dir)
	if err != nil {
		return nil, nil, err
	}
	res.OK = res.Status == StatusUnanchored
	checkAnchors(res, m, anchors)
	return res, m, nil
}

// VerifyManifest compares a manifest alone (no chunk files, e.g. a bundle exported without
// recordings) with the audit anchors.
func VerifyManifest(m *Manifest, anchors []Anchor) *VerifyResult {
	res := &VerifyResult{OK: m.ID != "" && validID(m.ID), Head: m.Cast.Head, Chunks: len(m.Cast.Chunks) + len(m.Events.Chunks)}
	if !res.OK {
		res.Error = fmt.Sprintf("manifest: invalid id %q", m.ID)
	}
	checkAnchors(res, m, anchors)
	return res
}
