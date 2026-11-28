package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"sort"
	"time"
)

// Finding codes reported by verification (docs/audit-format.md §8).
const (
	FindSeqGap              = "seq_gap"
	FindSeqOrder            = "seq_order"
	FindSeqMismatch         = "seq_mismatch"
	FindHashMismatch        = "hash_mismatch"
	FindPrevMismatch        = "prev_mismatch"
	FindMalformed           = "malformed"
	FindSealInvalid         = "seal_invalid"
	FindSealKeyMismatch     = "seal_key_mismatch"
	FindEpochRegression     = "epoch_regression"
	FindEpochAhead          = "epoch_ahead"
	FindTSRegression        = "ts_regression"
	FindStartUnanchored     = "start_unanchored"
	FindRetentionUnrecorded = "retention_unrecorded"
	FindCheckpointSig       = "checkpoint_signature"
	FindCheckpointMismatch  = "checkpoint_mismatch"
	FindCheckpointMissing   = "checkpoint_missing"
	FindCheckpointOrphan    = "checkpoint_orphan"
	FindCheckpointBeyond    = "checkpoint_beyond_head"
	FindKeyInvalid          = "key_invalid"
	FindKeyUnendorsed       = "key_unendorsed"
	FindKeyUntrusted        = "key_untrusted"
	FindKeyUnknown          = "key_unknown"
	FindTSAInvalid          = "tsa_invalid"
	FindTSAAnchor           = "tsa_anchor"
	FindTruncated           = "truncated"
	FindExternalMismatch    = "external_mismatch"
	FindExternalUnprotected = "external_unprotected"
	FindRecording           = "recording"
	FindNoCheckpoint        = "uncovered_tail"
)

// Finding severities.
const (
	FindingError   = "error"
	FindingWarning = "warning"
)

// tsaSkew is the tolerated clock difference between the bastion and a TSA.
const tsaSkew = 5 * time.Minute

// Finding is one problem found by verification.
type Finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Seq      int64  `json:"seq,omitempty"`
	Message  string `json:"message"`
}

func (f Finding) String() string {
	if f.Seq != 0 {
		return fmt.Sprintf("%s [%s] seq %d: %s", f.Severity, f.Code, f.Seq, f.Message)
	}
	return fmt.Sprintf("%s [%s] %s", f.Severity, f.Code, f.Message)
}

// Report is the detailed result of a verification.
type Report struct {
	OK                  bool               `json:"ok"`
	FirstSeq            int64              `json:"first_seq"`
	LastSeq             int64              `json:"last_seq"`
	Head                ChainPos           `json:"head"`
	Events              int64              `json:"events"`
	Checkpoints         int                `json:"checkpoints"`
	CheckpointsVerified int                `json:"checkpoints_verified"`
	TSATokens           int                `json:"tsa_tokens"`
	TSAVerified         int                `json:"tsa_verified"`
	SealsVerified       int64              `json:"seals_verified"`
	SealChecked         bool               `json:"seal_checked"`
	ExternalCheckpoints int                `json:"external_checkpoints"`
	ExternalEvents      int64              `json:"external_events"`
	Keys                []KeyInfo          `json:"keys"`
	Findings            []Finding          `json:"findings"`
	Notes               []string           `json:"notes,omitempty"`
	Recordings          map[string]RecSeal `json:"-"`
	suppressed          int
	maxFindings         int
}

// KeyInfo describes a signing key seen during verification.
type KeyInfo struct {
	KeyID     string `json:"key_id"`
	Public    string `json:"public"`
	PrevKeyID string `json:"prev_key_id,omitempty"`
	Endorsed  bool   `json:"endorsed"`
	Trusted   bool   `json:"trusted"`
}

// RecSeal is the head of a recording as announced by its recording.sealed event.
type RecSeal struct {
	Seq         int64  `json:"seq"`
	Head        string `json:"head"`
	EventsHead  string `json:"events_head,omitempty"`
	Session     string `json:"session,omitempty"`
	Chunks      int    `json:"chunks"`
	EventChunks int    `json:"event_chunks"`
	Bytes       int64  `json:"bytes"`
	EventBytes  int64  `json:"event_bytes"`
}

func (r *Report) add(sev, code string, seq int64, format string, args ...any) {
	if sev == FindingError {
		r.OK = false
	}
	if r.maxFindings > 0 && len(r.Findings) >= r.maxFindings {
		r.suppressed++
		return
	}
	r.Findings = append(r.Findings, Finding{Severity: sev, Code: code, Seq: seq, Message: fmt.Sprintf(format, args...)})
}

// FirstError returns the first error finding, if any.
func (r *Report) FirstError() *Finding {
	for i := range r.Findings {
		if r.Findings[i].Severity == FindingError {
			return &r.Findings[i]
		}
	}
	return nil
}

// ExternalCheckpoint is a checkpoint read from an independent copy (e.g. S3 with Object Lock).
type ExternalCheckpoint struct {
	Source    string
	Seq       int64
	Hash      string
	Payload   string
	Signature string
	KeyID     string
}

// VerifyOptions controls verification.
type VerifyOptions struct {
	// SealKey enables seal verification (offline only; the server does not know K_0).
	SealKey *VerificationKey
	// TrustedKeys pins signing public keys (base64). Keys endorsed by a trusted key are trusted
	// transitively. Empty: keys found in the input are trusted on first use.
	TrustedKeys []string
	// TSARoots, if set, is used to validate TSA certificate chains.
	TSARoots *x509.CertPool
	// After starts an incremental verification after a known good position.
	After *ChainPos
	// External checkpoints (WORM copies) to detect tail truncation and divergence.
	External []ExternalCheckpoint
	// ExternalMaxSeq is the highest event seq known to exist externally (0 = unknown).
	ExternalMaxSeq int64
	// ExternalMinSeq is the lowest event seq known to exist externally (0 = unknown).
	ExternalMinSeq int64
	// ExternalEvents are stored events read from an external copy (WORM segments); every one
	// that overlaps the verified range must be byte-identical to the local event.
	ExternalEvents map[int64]ExternalEvent
	// ExternalFindings are problems found in the external copy itself (ExternalCopy.Findings).
	ExternalFindings []Finding
	// ExternalNotes are added to the report's notes.
	ExternalNotes []string
	// RangeStart marks the input as a range export (a bundle with --from/--to) whose start may
	// lie anywhere: events before the first one need no audit.retention.pruned record.
	RangeStart bool
	// RangeEnd marks a range export whose end was limited (--to): external data beyond its last
	// event is expected and not evidence of truncation.
	RangeEnd bool
	// SnapshotAt is when the input was taken (bundle creation time). External data written after
	// it is not evidence of truncation. Zero: the input is the live chain (audit.db).
	SnapshotAt time.Time
	// MinRetentionDays, if set, rejects a retention record that pruned with fewer days.
	MinRetentionDays int
	// CollectRecordings fills Report.Recordings from recording.sealed events.
	CollectRecordings bool
	// MaxFindings limits the number of reported findings (default 200).
	MaxFindings int
}

type rawEvent struct {
	rowSeq int64 // seq as stored outside the body (DB column / line number); 0 if unknown
	body   []byte
}

type metaInfo struct {
	SealFingerprint string
	SealStart       int64
	EpochSeconds    int64
}

type keyRecord struct {
	KeyID       string `json:"key_id"`
	Public      string `json:"public"`
	CreatedAt   string `json:"created_at"`
	PrevKeyID   string `json:"prev_key_id"`
	Endorsement string `json:"endorsement"`
	Statement   string `json:"statement"`
	EventSeq    int64  `json:"event_seq"`
}

// chainSource abstracts audit.db, an export bundle or any other copy of the chain.
type chainSource interface {
	meta(ctx context.Context) (metaInfo, error)
	keys(ctx context.Context) ([]keyRecord, error)
	events(ctx context.Context, afterSeq int64) iter.Seq2[rawEvent, error]
	checkpoints(ctx context.Context, fromSeq int64) iter.Seq2[*checkpointRecord, error]
}

type verifiedKey struct {
	pub     ed25519.PublicKey
	trusted bool
}

func verifyKeys(recs []keyRecord, opts *VerifyOptions, rep *Report) map[string]*verifiedKey {
	pinned := map[string]bool{}
	for _, k := range opts.TrustedKeys {
		pinned[k] = true
	}
	out := map[string]*verifiedKey{}
	// Keys are processed in registration order so that endorsements can be checked transitively.
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].EventSeq < recs[j].EventSeq })
	for _, k := range recs {
		pub, err := base64.StdEncoding.DecodeString(k.Public)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			rep.add(FindingError, FindKeyInvalid, k.EventSeq, "signing key %s: invalid public key", k.KeyID)
			continue
		}
		if KeyID(pub) != k.KeyID {
			rep.add(FindingError, FindKeyInvalid, k.EventSeq, "signing key %s: key id does not match public key", k.KeyID)
			continue
		}
		vk := &verifiedKey{pub: pub, trusted: len(pinned) == 0 || pinned[k.Public]}
		info := KeyInfo{KeyID: k.KeyID, Public: k.Public, PrevKeyID: k.PrevKeyID}
		var st rotationStatement
		if k.Statement != "" {
			if err := json.Unmarshal([]byte(k.Statement), &st); err != nil || st.Type != rotationType ||
				st.KeyID != k.KeyID || st.Public != k.Public || st.PrevKeyID != k.PrevKeyID {
				rep.add(FindingError, FindKeyInvalid, k.EventSeq, "signing key %s: rotation statement does not match the key", k.KeyID)
				continue
			}
		}
		if k.PrevKeyID != "" {
			prev := out[k.PrevKeyID]
			sig, _ := base64.StdEncoding.DecodeString(k.Endorsement)
			switch {
			case prev == nil:
				rep.add(FindingError, FindKeyUnendorsed, k.EventSeq, "signing key %s claims predecessor %s, which is unknown", k.KeyID, k.PrevKeyID)
			case !ed25519.Verify(prev.pub, []byte(k.Statement), sig):
				rep.add(FindingError, FindKeyUnendorsed, k.EventSeq, "signing key %s: endorsement by %s is invalid", k.KeyID, k.PrevKeyID)
			default:
				info.Endorsed = true
				vk.trusted = vk.trusted || prev.trusted
			}
		} else if len(out) > 0 {
			rep.add(FindingWarning, FindKeyUnendorsed, k.EventSeq,
				"signing key %s was introduced without endorsement by a previous key (key replaced)", k.KeyID)
		}
		info.Trusted = vk.trusted
		rep.Keys = append(rep.Keys, info)
		out[k.KeyID] = vk
	}
	if len(pinned) == 0 && len(out) > 0 {
		rep.Notes = append(rep.Notes, "signing keys were taken from the input (trust on first use); pin them with --trust-key")
	}
	return out
}

// verifyCheckpointRecord checks the signature (and TSA token) of a checkpoint.
func verifyCheckpointRecord(c *checkpointRecord, keys map[string]*verifiedKey, opts *VerifyOptions, rep *Report) (ok bool, tsaTime time.Time) {
	var p checkpointPayload
	if err := json.Unmarshal([]byte(c.Payload), &p); err != nil || p.Type != checkpointType {
		rep.add(FindingError, FindCheckpointSig, c.Seq, "checkpoint payload is malformed")
		return false, time.Time{}
	}
	if p.Seq != c.Seq || p.Hash != c.Hash || p.Epoch != c.Epoch || p.KeyID != c.KeyID {
		rep.add(FindingError, FindCheckpointSig, c.Seq, "checkpoint fields differ from the signed payload")
		return false, time.Time{}
	}
	k := keys[c.KeyID]
	if k == nil {
		rep.add(FindingError, FindKeyUnknown, c.Seq, "checkpoint signed by unknown key %s", c.KeyID)
		return false, time.Time{}
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || !ed25519.Verify(k.pub, []byte(c.Payload), sig) {
		rep.add(FindingError, FindCheckpointSig, c.Seq, "checkpoint signature invalid (key %s)", c.KeyID)
		return false, time.Time{}
	}
	if !k.trusted {
		rep.add(FindingError, FindKeyUntrusted, c.Seq, "checkpoint signed by key %s, which is not trusted", c.KeyID)
		return false, time.Time{}
	}
	if c.TSAToken != "" {
		rep.TSATokens++
		tok, err := base64.StdEncoding.DecodeString(c.TSAToken)
		if err != nil {
			rep.add(FindingError, FindTSAInvalid, c.Seq, "TSA token is not base64")
			return true, time.Time{}
		}
		t, err := VerifyTimestampToken(tok, []byte(c.Payload), opts.TSARoots)
		if err != nil {
			rep.add(FindingError, FindTSAInvalid, c.Seq, "TSA token invalid: %v", err)
			return true, time.Time{}
		}
		rep.TSAVerified++
		if cpTS, err := time.Parse(time.RFC3339Nano, p.TS); err == nil && cpTS.After(t.Add(tsaSkew)) {
			rep.add(FindingError, FindTSAAnchor, c.Seq, "checkpoint claims %s but the TSA attests %s", p.TS, t.UTC().Format(time.RFC3339))
		}
		return true, t
	}
	return true, time.Time{}
}

type eventFields struct {
	Seq     int64          `json:"seq"`
	TS      string         `json:"ts"`
	Type    string         `json:"type"`
	Epoch   int64          `json:"epoch"`
	Prev    string         `json:"prev"`
	Session string         `json:"session"`
	Subject *Subject       `json:"subject"`
	Data    map[string]any `json:"data"`
}

// verifyChain verifies a chain source. It never stops at the first problem; findings are
// collected in the report.
func verifyChain(ctx context.Context, src chainSource, opts VerifyOptions) (*Report, error) {
	rep := &Report{OK: true, maxFindings: opts.MaxFindings}
	if rep.maxFindings == 0 {
		rep.maxFindings = 200
	}
	if opts.CollectRecordings {
		rep.Recordings = map[string]RecSeal{}
	}
	meta, err := src.meta(ctx)
	if err != nil {
		return nil, err
	}
	krecs, err := src.keys(ctx)
	if err != nil {
		return nil, err
	}
	keys := verifyKeys(krecs, &opts, rep)

	// Seal parameters.
	var deriver *sealDeriver
	var schedStart time.Time
	var schedLen time.Duration
	if meta.EpochSeconds > 0 {
		schedStart, schedLen = time.Unix(meta.SealStart, 0).UTC(), time.Duration(meta.EpochSeconds)*time.Second
	}
	if sk := opts.SealKey; sk != nil {
		rep.SealChecked = true
		if sk.Length <= 0 {
			return nil, errors.New("audit: the seal key carries no epoch schedule (use the full fsk1: verification key)")
		}
		if !hexEqual(SealFingerprint(sk.K0), meta.SealFingerprint) {
			rep.add(FindingError, FindSealKeyMismatch, 0, "the given seal key does not match this audit log (fingerprint %s, expected %q)",
				SealFingerprint(sk.K0), meta.SealFingerprint)
			rep.SealChecked = false
		} else {
			deriver = newSealDeriver(sk.K0)
		}
		// The schedule always comes from the offline key; any difference to the input is an error
		// (someone who stole K_e could otherwise shift it to defeat the epoch_ahead check).
		switch {
		case schedLen <= 0:
			rep.add(FindingError, FindSealKeyMismatch, 0, "the input records no epoch schedule (seal start and epoch length missing)")
		case !sk.Start.Equal(schedStart) || sk.Length != schedLen:
			rep.add(FindingError, FindSealKeyMismatch, 0, "the epoch schedule recorded in the input (start %d, %d s) differs from the verification key's (start %d, %d s)",
				schedStart.Unix(), int64(schedLen/time.Second), sk.Start.Unix(), int64(sk.Length/time.Second))
		}
		schedStart, schedLen = sk.Start, sk.Length
	} else {
		rep.Notes = append(rep.Notes, "seals not verified (no --seal-key given); the epoch schedule is taken from the input")
	}

	after := int64(0)
	prevHash := ""
	if opts.After != nil {
		after, prevHash = opts.After.Seq, opts.After.Hash
	}
	cpFrom := after
	nextCP, stopCP := iter.Pull2(src.checkpoints(ctx, cpFrom))
	defer stopCP()
	var pendingCP *checkpointRecord
	pullCP := func() (*checkpointRecord, error) {
		if pendingCP != nil {
			c := pendingCP
			pendingCP = nil
			return c, nil
		}
		c, err, ok := nextCP()
		if !ok {
			return nil, nil
		}
		return c, err
	}
	type cpState struct {
		rec     *checkpointRecord
		ok      bool
		tsaTime time.Time
	}
	checkCP := func(c *checkpointRecord) cpState {
		rep.Checkpoints++
		ok, t := verifyCheckpointRecord(c, keys, &opts, rep)
		if ok {
			rep.CheckpointsVerified++
		}
		return cpState{c, ok, t}
	}
	var ext []ExternalCheckpoint
	extTS := map[int64]time.Time{} // signed ts of the external checkpoints
	for _, x := range opts.External {
		k := keys[x.KeyID]
		sig, _ := base64.StdEncoding.DecodeString(x.Signature)
		var p checkpointPayload
		switch {
		case x.Payload == "" || x.Signature == "":
			rep.add(FindingError, FindExternalMismatch, x.Seq, "external checkpoint in %s is not signed; it was not compared", x.Source)
			continue
		case k == nil:
			rep.add(FindingError, FindExternalMismatch, x.Seq, "external checkpoint in %s is signed by key %s, which is not in the local key list", x.Source, x.KeyID)
			continue
		case !ed25519.Verify(k.pub, []byte(x.Payload), sig) || json.Unmarshal([]byte(x.Payload), &p) != nil || p.Type != checkpointType ||
			p.Seq != x.Seq || p.Hash != x.Hash || p.KeyID != x.KeyID:
			rep.add(FindingError, FindExternalMismatch, x.Seq, "external checkpoint in %s has an invalid signature", x.Source)
			continue
		case !k.trusted:
			rep.add(FindingError, FindKeyUntrusted, x.Seq, "external checkpoint in %s is signed by key %s, which is not trusted; it was not compared", x.Source, x.KeyID)
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, p.TS); err == nil {
			extTS[x.Seq] = t
		}
		ext = append(ext, x)
	}
	if len(ext) > 0 && len(opts.TrustedKeys) == 0 {
		rep.Notes = append(rep.Notes, "external checkpoints were verified with signing keys taken from the input (trust on first use); pin them with --trust-key")
	}
	sort.Slice(ext, func(i, j int) bool { return ext[i].Seq < ext[j].Seq })
	rep.ExternalCheckpoints = len(ext)
	for _, f := range opts.ExternalFindings {
		rep.add(f.Severity, f.Code, f.Seq, "%s", f.Message)
	}
	rep.Notes = append(rep.Notes, opts.ExternalNotes...)
	extIdx := 0

	expected := after + 1
	first := true
	var lastEpoch int64 = -1
	var lastTS time.Time
	var anchor *cpState
	var lastCovered int64
	var lastType string
	cpSigs := map[int64]string{} // seq → signature of checkpoints seen (to match audit.checkpoint events)
	var need *pruneReq           // retention record required for a missing prefix
	var extBelow int64           // external checkpoints/events below the first retained event
	if u, ok := src.(retentionMarker); ok {
		if on, err := u.retentionUnlocked(ctx); err != nil {
			return nil, err
		} else if on {
			rep.add(FindingError, FindRetentionUnrecorded, 0, "the retention_unlock marker is present outside the retention transaction: events can be deleted (tampering)")
		}
	}

	for re, err := range src.events(ctx, after) {
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		canon, storedHash, seal, perr := splitBody(re.body)
		var ev eventFields
		if perr == nil {
			perr = json.Unmarshal(re.body, &ev)
		}
		if perr != nil {
			rep.add(FindingError, FindMalformed, re.rowSeq, "event cannot be parsed: %v", perr)
			expected++
			continue
		}
		rep.Events++
		if re.rowSeq != 0 && re.rowSeq != ev.Seq {
			rep.add(FindingError, FindSeqMismatch, re.rowSeq, "stored at position %d but the event says seq %d", re.rowSeq, ev.Seq)
		}
		// Checkpoints before this event.
		for {
			c, err := pullCP()
			if err != nil {
				return nil, err
			}
			if c == nil {
				break
			}
			if c.Seq >= ev.Seq {
				pendingCP = c
				break
			}
			st := checkCP(c)
			switch {
			case first && c.Seq == ev.Seq-1:
				anchor = &st
				cpSigs[c.Seq] = c.Signature
			case first || c.Seq < expected:
				// before the retained range (pruned) or already passed: signature only
			default:
				rep.add(FindingError, FindCheckpointOrphan, c.Seq, "a signed checkpoint covers seq %d, but that event is missing", c.Seq)
			}
		}
		if first {
			first = false
			rep.FirstSeq = ev.Seq
			switch {
			case opts.After != nil:
				// incremental: prevHash is the known good hash
			case ev.Seq == 1:
				prevHash = GenesisPrev
			case anchor != nil && anchor.ok:
				prevHash = anchor.rec.Hash
				if opts.RangeStart {
					rep.Notes = append(rep.Notes, fmt.Sprintf("chain starts at seq %d, anchored by the checkpoint at seq %d (range export: older events not exported)", ev.Seq, anchor.rec.Seq))
				} else {
					// A missing prefix is only legitimate if retention recorded its removal.
					need = &pruneReq{seq: anchor.rec.Seq, hash: anchor.rec.Hash}
					need.cpTS, _ = time.Parse(time.RFC3339Nano, anchor.rec.TS)
				}
			default:
				rep.add(FindingError, FindStartUnanchored, ev.Seq, "first event is not seq 1 and no valid checkpoint at seq %d anchors it", ev.Seq-1)
				prevHash = ev.Prev
			}
			expected = ev.Seq
			lastCovered = ev.Seq - 1
		}
		// Sequence.
		switch {
		case ev.Seq > expected:
			if ev.Seq-1 == expected {
				rep.add(FindingError, FindSeqGap, ev.Seq, "event %d is missing (deleted)", expected)
			} else {
				rep.add(FindingError, FindSeqGap, ev.Seq, "events %d–%d are missing (deleted)", expected, ev.Seq-1)
			}
		case ev.Seq < expected:
			rep.add(FindingError, FindSeqOrder, ev.Seq, "seq %d appears after seq %d (reordered or duplicated)", ev.Seq, expected-1)
		}
		// Hash.
		h, herr := chainHash(ev.Prev, canon)
		if herr != nil || !hexEqual(h, storedHash) {
			rep.add(FindingError, FindHashMismatch, ev.Seq, "hash mismatch: the event content was modified (%s event)", ev.Type)
		}
		if !hexEqual(ev.Prev, prevHash) {
			rep.add(FindingError, FindPrevMismatch, ev.Seq, "prev does not match the hash of the preceding event (inserted, removed or reordered event)")
		}
		// Time (§2.2 rule 4).
		evTS, tsErr := time.Parse(time.RFC3339Nano, ev.TS)
		switch {
		case tsErr != nil:
			rep.add(FindingError, FindMalformed, ev.Seq, "invalid ts %q", ev.TS)
		case evTS.Before(lastTS):
			rep.add(FindingError, FindTSRegression, ev.Seq, "ts %s is before the previous event's ts %s", ev.TS, lastTS.UTC().Format(time.RFC3339Nano))
		default:
			lastTS = evTS
		}
		// Seal.
		if ev.Epoch < lastEpoch {
			rep.add(FindingError, FindEpochRegression, ev.Seq, "epoch %d is older than the previous event's epoch %d", ev.Epoch, lastEpoch)
		}
		if schedLen > 0 && tsErr == nil {
			if allowed := epochAt(schedStart, schedLen, evTS); ev.Epoch > allowed {
				rep.add(FindingError, FindEpochAhead, ev.Seq, "sealed in epoch %d, but its timestamp %s belongs to epoch %d (sealed with a later key)", ev.Epoch, ev.TS, allowed)
			}
		}
		if deriver != nil {
			k, err := deriver.key(ev.Epoch)
			var want string
			if err == nil {
				want, err = sealOf(k, storedHash)
			}
			if err != nil || !hexEqual(want, seal) {
				rep.add(FindingError, FindSealInvalid, ev.Seq, "seal invalid for epoch %d (forged with a later key or altered)", ev.Epoch)
			} else {
				rep.SealsVerified++
			}
		}
		lastEpoch = ev.Epoch
		// Checkpoint covering this event.
		if c, err := pullCP(); err != nil {
			return nil, err
		} else if c != nil && c.Seq == ev.Seq {
			st := checkCP(c)
			cpSigs[c.Seq] = c.Signature
			if !hexEqual(c.Hash, storedHash) || c.Epoch != ev.Epoch {
				rep.add(FindingError, FindCheckpointMismatch, ev.Seq, "chain differs from the signed checkpoint (rewritten history)")
			} else if st.ok {
				lastCovered = ev.Seq
			}
			if !st.tsaTime.IsZero() {
				if ts, err := time.Parse(time.RFC3339Nano, ev.TS); err == nil && ts.After(st.tsaTime.Add(tsaSkew)) {
					rep.add(FindingError, FindTSAAnchor, ev.Seq, "event time %s is after the TSA time %s of its checkpoint", ev.TS, st.tsaTime.UTC().Format(time.RFC3339))
				}
				if schedLen > 0 {
					if allowed := epochAt(schedStart, schedLen, st.tsaTime.Add(tsaSkew)); ev.Epoch > allowed {
						rep.add(FindingError, FindTSAAnchor, ev.Seq, "epoch %d did not exist yet at the TSA time %s (sealed with a later key)", ev.Epoch, st.tsaTime.UTC().Format(time.RFC3339))
					}
				}
			}
		} else if c != nil {
			pendingCP = c
		}
		// External copies.
		for extIdx < len(ext) && ext[extIdx].Seq <= ev.Seq {
			x := ext[extIdx]
			extIdx++
			if x.Seq < rep.FirstSeq {
				if x.Seq == rep.FirstSeq-1 && anchor != nil && !hexEqual(x.Hash, anchor.rec.Hash) {
					rep.add(FindingError, FindExternalMismatch, x.Seq, "the checkpoint anchoring the start differs from the external checkpoint in %s", x.Source)
				}
				extBelow++
				continue
			}
			if x.Seq == ev.Seq && !hexEqual(x.Hash, storedHash) {
				rep.add(FindingError, FindExternalMismatch, ev.Seq, "differs from the external checkpoint in %s (rewritten history)", x.Source)
			}
		}
		if x, ok := opts.ExternalEvents[ev.Seq]; ok {
			rep.ExternalEvents++
			if sha256.Sum256(re.body) != x.Digest {
				rep.add(FindingError, FindExternalMismatch, ev.Seq, "differs from the event in the WORM segment %s (rewritten history)", x.Object)
			}
		}
		// Events with cross references.
		switch ev.Type {
		case TAuditCheckpoint:
			cs, _ := ev.Data["seq"].(float64)
			sig, _ := ev.Data["signature"].(string)
			if s, ok := cpSigs[int64(cs)]; !ok {
				rep.add(FindingError, FindCheckpointMissing, ev.Seq, "announces checkpoint %d, which is missing from the checkpoint list (checkpoints are never deleted)", int64(cs))
			} else if s != sig {
				rep.add(FindingError, FindCheckpointMismatch, ev.Seq, "announced checkpoint %d differs from the stored one", int64(cs))
			}
			delete(cpSigs, int64(cs))
		case TSealRotated:
			// The setup event records the schedule inside the sealed chain.
			if r, _ := ev.Data["reason"].(string); r == "setup" && opts.SealKey != nil {
				st, _ := ev.Data["start"].(string)
				t0, err := time.Parse(time.RFC3339, st)
				if err != nil || !t0.Equal(opts.SealKey.Start) || int64(numField(ev.Data["epoch_seconds"])) != int64(opts.SealKey.Length/time.Second) {
					rep.add(FindingError, FindSealKeyMismatch, ev.Seq, "the seal setup event records an epoch schedule (start %s, %v s) that differs from the verification key's",
						st, ev.Data["epoch_seconds"])
				}
			}
		case TAuditPruned:
			if need != nil && !need.done && int64(numField(ev.Data["to_seq"])) == need.seq {
				need.done = true
				need.ok = checkPruneRecord(rep, &ev, need, &opts)
			}
		case TRecSealed:
			if rep.Recordings != nil && ev.Subject != nil {
				head, _ := ev.Data["head"].(string)
				eh, _ := ev.Data["events_head"].(string)
				rep.Recordings[ev.Subject.ID] = RecSeal{Seq: ev.Seq, Head: head, EventsHead: eh, Session: ev.Session,
					Chunks: int(numField(ev.Data["chunks"])), EventChunks: int(numField(ev.Data["event_chunks"])),
					Bytes: int64(numField(ev.Data["bytes"])), EventBytes: int64(numField(ev.Data["event_bytes"]))}
			}
		}
		prevHash = storedHash
		lastType = ev.Type
		rep.LastSeq = ev.Seq
		ts, _ := time.Parse(time.RFC3339Nano, ev.TS)
		rep.Head = ChainPos{Seq: ev.Seq, Hash: storedHash, TS: ts}
		if ev.Seq >= expected {
			expected = ev.Seq + 1
		}
	}
	if need != nil && !need.done {
		rep.add(FindingError, FindRetentionUnrecorded, rep.FirstSeq,
			"events before seq %d are missing and no audit.retention.pruned event records their removal up to seq %d (prefix deleted outside retention)",
			rep.FirstSeq, need.seq)
	}
	if rep.FirstSeq > 1 && !opts.RangeStart && opts.After == nil && (need == nil || !need.ok) {
		for seq, x := range opts.ExternalEvents {
			if seq < rep.FirstSeq {
				extBelow++
				if seq == rep.FirstSeq-1 && anchor != nil && !hexEqual(x.Hash, anchor.rec.Hash) {
					rep.add(FindingError, FindExternalMismatch, seq, "the checkpoint anchoring the start differs from the event in the WORM segment %s", x.Object)
				}
			}
		}
		if extBelow > 0 || (opts.ExternalMinSeq > 0 && opts.ExternalMinSeq < rep.FirstSeq) {
			rep.add(FindingError, FindExternalMismatch, rep.FirstSeq,
				"the external copy holds events before seq %d that are missing locally without a valid retention record (prefix deleted)", rep.FirstSeq)
		}
	}
	// Remaining checkpoints are beyond the last event: the tail was cut off.
	for {
		c, err := pullCP()
		if err != nil {
			return nil, err
		}
		if c == nil {
			break
		}
		checkCP(c)
		if c.Seq > rep.LastSeq {
			rep.add(FindingError, FindCheckpointBeyond, c.Seq, "a signed checkpoint covers seq %d, but the chain ends at seq %d (tail truncated)", c.Seq, rep.LastSeq)
		}
	}
	extMax, extSrc := opts.ExternalMaxSeq, "external copy"
	for _, x := range ext {
		if x.Seq > extMax {
			extMax, extSrc = x.Seq, x.Source
		}
	}
	if extMax > rep.LastSeq && rep.Events > 0 {
		switch {
		case opts.RangeEnd:
			rep.Notes = append(rep.Notes, fmt.Sprintf("the external copy continues beyond the end of this range export (up to seq %d); not compared", extMax))
		case !opts.SnapshotAt.IsZero():
			// A copy taken at SnapshotAt: only external data that existed by then is evidence.
			if seq, src, ok := externalBefore(ext, extTS, opts.ExternalEvents, rep.LastSeq, opts.SnapshotAt); ok {
				rep.add(FindingError, FindTruncated, seq, "%s holds seq %d from before this bundle was created (%s), but the bundle ends at seq %d: tail truncated",
					src, seq, opts.SnapshotAt.UTC().Format(time.RFC3339), rep.LastSeq)
			} else {
				rep.Notes = append(rep.Notes, fmt.Sprintf("the external copy holds events up to seq %d written after this bundle was created; not compared", extMax))
			}
		default:
			rep.add(FindingError, FindTruncated, extMax, "%s holds seq %d, but the chain ends at seq %d: tail truncated (%d events missing)",
				extSrc, extMax, rep.LastSeq, extMax-rep.LastSeq)
		}
	}
	if rep.Events == 0 && opts.After == nil {
		rep.add(FindingError, FindMalformed, 0, "no events")
	}
	// The announcement of the newest checkpoint is necessarily not covered by it.
	if rep.LastSeq > lastCovered && rep.Events > 0 && !(rep.LastSeq == lastCovered+1 && lastType == TAuditCheckpoint) {
		rep.add(FindingWarning, FindNoCheckpoint, rep.LastSeq, "events %d–%d are not yet covered by a signed checkpoint", lastCovered+1, rep.LastSeq)
	}
	if len(opts.External) == 0 && opts.ExternalMaxSeq == 0 && len(opts.ExternalEvents) == 0 {
		rep.Notes = append(rep.Notes, "tail truncation cannot be detected from a local copy alone; compare with --against")
	}
	if rep.suppressed > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d further findings suppressed", rep.suppressed))
	}
	return rep, nil
}

// pruneReq is the retention record a chain that does not start at seq 1 needs.
type pruneReq struct {
	seq      int64     // last pruned seq (= anchoring checkpoint)
	hash     string    // its hash
	cpTS     time.Time // signing time of the anchoring checkpoint
	done, ok bool
}

// retentionMarker is implemented by sources that can see the retention_unlock marker.
type retentionMarker interface {
	retentionUnlocked(ctx context.Context) (bool, error)
}

func numField(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	}
	return 0
}

// checkPruneRecord checks the audit.retention.pruned event that justifies a missing prefix
// (docs/audit-format.md §9): it must name the anchoring checkpoint and its hash, and the pruned
// days must have been older than retention_days at the time of the event.
func checkPruneRecord(rep *Report, ev *eventFields, need *pruneReq, opts *VerifyOptions) bool {
	lastHash, _ := ev.Data["last_hash"].(string)
	lastDay, _ := ev.Data["last_day"].(string)
	days := int(numField(ev.Data["retention_days"]))
	cpSeq := int64(numField(ev.Data["checkpoint_seq"]))
	ts, err := time.Parse(time.RFC3339Nano, ev.TS)
	switch {
	case !hexEqual(lastHash, need.hash) || cpSeq != need.seq:
		rep.add(FindingError, FindRetentionUnrecorded, ev.Seq,
			"audit.retention.pruned (up to seq %d) does not match the checkpoint that anchors the start (hash or checkpoint differ)", need.seq)
	case err != nil || days < 1 || lastDay == "" || lastDay >= dayOf(ts.AddDate(0, 0, -days)):
		rep.add(FindingError, FindRetentionUnrecorded, ev.Seq,
			"audit.retention.pruned is implausible: last pruned day %q is not older than retention_days %d before %s", lastDay, days, ev.TS)
	case !need.cpTS.IsZero() && need.cpTS.After(ts):
		rep.add(FindingError, FindRetentionUnrecorded, ev.Seq,
			"audit.retention.pruned at %s precedes the anchoring checkpoint signed at %s", ev.TS, need.cpTS.Format(time.RFC3339))
	case opts.MinRetentionDays > 0 && days < opts.MinRetentionDays:
		rep.add(FindingError, FindRetentionUnrecorded, ev.Seq,
			"events up to seq %d were pruned with retention_days %d, less than the required %d", need.seq, days, opts.MinRetentionDays)
	default:
		rep.Notes = append(rep.Notes, fmt.Sprintf("chain starts at seq %d: events up to seq %d (days up to %s) were removed by retention (retention_days %d, recorded at seq %d)",
			need.seq+1, need.seq, lastDay, days, ev.Seq))
		return true
	}
	return false
}

// externalBefore finds external evidence of an event after last that existed at snapshot.
func externalBefore(ext []ExternalCheckpoint, extTS map[int64]time.Time, evs map[int64]ExternalEvent, last int64, snapshot time.Time) (int64, string, bool) {
	for _, x := range ext {
		if t, ok := extTS[x.Seq]; ok && x.Seq > last && !t.After(snapshot) {
			return x.Seq, x.Source, true
		}
	}
	if e, ok := evs[last+1]; ok && !e.TS.IsZero() && !e.TS.After(snapshot) {
		return last + 1, e.Object, true
	}
	return 0, "", false
}
