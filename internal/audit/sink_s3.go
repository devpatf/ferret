package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// S3 sink with Object Lock (docs/audit-format.md §6.4, docs/worm-s3.md). Only standard S3 calls
// are used (GetObjectLockConfiguration, GetBucketVersioning, PutObject with retention and
// If-None-Match, ListObjectVersions, GetObject with versionId), so any S3-compatible store with
// Object Lock works (AWS, MinIO, RustFS, Ceph RGW, B2).

// S3Location addresses a bucket/prefix on an S3-compatible endpoint.
type S3Location struct {
	Endpoint  string // host[:port] or http(s)://host[:port]
	Region    string // default us-east-1
	Bucket    string
	Prefix    string
	AccessKey string
	SecretKey string
	Insecure  bool // plain http (only if Endpoint has no scheme)
	Transport http.RoundTripper
}

// NewS3Client creates a path-style minio-go client for loc.
func NewS3Client(loc S3Location) (*minio.Client, error) {
	ep, secure := loc.Endpoint, !loc.Insecure
	if strings.Contains(ep, "://") {
		u, err := url.Parse(ep)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("s3: invalid endpoint %q", ep)
		}
		ep, secure = u.Host, u.Scheme == "https"
	}
	if ep == "" || loc.Bucket == "" {
		return nil, errors.New("s3: endpoint and bucket are required")
	}
	region := loc.Region
	if region == "" {
		region = "us-east-1"
	}
	return minio.New(ep, &minio.Options{
		Creds: credentials.NewStaticV4(loc.AccessKey, loc.SecretKey, ""), Secure: secure, Region: region,
		BucketLookup: minio.BucketLookupPath, Transport: loc.Transport,
	})
}

func normPrefix(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	return p + "/"
}

// S3 object names.
func s3EventObject(prefix string, ts time.Time, first, last int64) string {
	return fmt.Sprintf("%sevents/%s/%020d-%020d.jsonl", prefix, ts.UTC().Format("2006/01/02/1504"), first, last)
}
func s3CheckpointObject(prefix string, seq int64) string {
	return fmt.Sprintf("%scheckpoints/%020d.json", prefix, seq)
}
func s3KeyObject(prefix, keyID string) string { return prefix + "keys/" + keyID + ".json" }

// S3CheckpointObject is the content of checkpoints/<seq>.json.
type S3CheckpointObject struct {
	Format     string           `json:"format"` // ferret-checkpoint-object/v1
	Checkpoint checkpointRecord `json:"checkpoint"`
	Public     string           `json:"public"` // signing key (base64)
}

type s3Sink struct {
	l         *Log
	id        string
	client    *minio.Client
	bucket    string
	prefix    string
	mode      minio.RetentionMode
	retention time.Duration
	segment   time.Duration
	hb        bool
	lock      map[string]any
	// noConditional is set once the store rejected If-None-Match on PUT.
	noConditional atomic.Bool
}

func newS3Sink(ctx context.Context, l *Log, cfg SinkConfig, secret string, validate bool) (sink, error) {
	o := cfg.Options
	loc := S3Location{Endpoint: optString(o, "endpoint"), Region: optString(o, "region"), Bucket: optString(o, "bucket"),
		Prefix: optString(o, "prefix"), AccessKey: optString(o, "access_key"), SecretKey: secret, Insecure: optBool(o, "insecure", false)}
	client, err := NewS3Client(loc)
	if err != nil {
		return nil, fmt.Errorf("sink %s: %w", cfg.ID, err)
	}
	mode := minio.RetentionMode(strings.ToUpper(optString(o, "mode")))
	if mode == "" {
		mode = minio.Compliance
	}
	if !mode.IsValid() {
		return nil, fmt.Errorf("sink %s: s3: mode must be COMPLIANCE or GOVERNANCE", cfg.ID)
	}
	days := optInt(o, "retention_days", defaultAuditDays)
	if days < 1 {
		return nil, fmt.Errorf("sink %s: s3: retention_days must be at least 1", cfg.ID)
	}
	seg := optInt(o, "segment_seconds", 60)
	if seg < 1 || seg > 3600 {
		return nil, fmt.Errorf("sink %s: s3: segment_seconds must be 1..3600", cfg.ID)
	}
	s := &s3Sink{l: l, id: cfg.ID, client: client, bucket: loc.Bucket, prefix: normPrefix(loc.Prefix), mode: mode,
		retention: time.Duration(days) * 24 * time.Hour, segment: time.Duration(seg) * time.Second, hb: optBool(o, "heartbeat", false),
		lock: map[string]any{"bucket": loc.Bucket, "prefix": normPrefix(loc.Prefix), "mode": string(mode), "retention_days": days}}
	if validate {
		if err := s.checkObjectLock(ctx); err != nil {
			return nil, fmt.Errorf("sink %s: %w", cfg.ID, err)
		}
	}
	return s, nil
}

// checkObjectLock verifies that Object Lock is enabled on the bucket and records its default
// retention.
func (s *s3Sink) checkObjectLock(ctx context.Context) error {
	enabled, mode, validity, unit, err := s.client.GetObjectLockConfig(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("s3: cannot read Object Lock configuration of bucket %q: %w", s.bucket, err)
	}
	if enabled != "Enabled" {
		return fmt.Errorf("s3: Object Lock is not enabled on bucket %q", s.bucket)
	}
	s.lock["object_lock"] = enabled
	if mode != nil {
		s.lock["bucket_default_mode"] = string(*mode)
	}
	if validity != nil && unit != nil {
		s.lock["bucket_default_retention"] = fmt.Sprintf("%d %s", *validity, strings.ToLower(string(*unit)))
	}
	s.lock["verified_at"] = time.Now().UTC().Format(time.RFC3339)
	return nil
}

func (s *s3Sink) put(ctx context.Context, name, contentType string, b []byte, retain bool) error {
	opts := minio.PutObjectOptions{ContentType: contentType, SendContentMd5: true, DisableMultipart: true}
	if !retain {
		_, err := s.client.PutObject(ctx, s.bucket, name, bytes.NewReader(b), int64(len(b)), opts)
		if err != nil {
			return fmt.Errorf("s3 put %s: %w", name, err)
		}
		return nil
	}
	opts.Mode = s.mode
	opts.RetainUntilDate = time.Now().Add(s.retention).UTC().Truncate(time.Second)
	// WORM objects are written exactly once. A redelivery (at-least-once outbox) finds an
	// identical object and is a no-op; a different object under the same key is never
	// overwritten: in a versioned bucket that would add a new current version and hide the
	// original from readers that do not list versions.
	if err := s.checkExisting(ctx, name, b); !errors.Is(err, errS3Absent) {
		return err
	}
	if !s.noConditional.Load() {
		opts.SetMatchETagExcept("*") // If-None-Match: * (conditional write)
	}
	_, err := s.client.PutObject(ctx, s.bucket, name, bytes.NewReader(b), int64(len(b)), opts)
	if err == nil {
		return nil
	}
	resp := minio.ToErrorResponse(err)
	switch {
	case resp.StatusCode == http.StatusPreconditionFailed || resp.Code == "PreconditionFailed" ||
		resp.StatusCode == http.StatusConflict && resp.Code == "ConditionalRequestConflict":
		// Created concurrently (or the store hid it from the first check): compare again.
		if err := s.checkExisting(ctx, name, b); !errors.Is(err, errS3Absent) {
			return err
		}
		return fmt.Errorf("s3 put %s: conditional write refused but the object cannot be read: %w", name, err)
	case !s.noConditional.Load() && (resp.StatusCode == http.StatusNotImplemented || resp.Code == "NotImplemented"):
		// The store does not support conditional writes. Fall back to plain writes; overwrites
		// stay detectable by `verify --against`, which inspects all object versions.
		s.noConditional.Store(true)
		s.l.log.Warn("s3 sink: the store does not support conditional writes (If-None-Match); falling back to check-then-write", "sink", s.id)
		return s.put(ctx, name, contentType, b, retain)
	}
	return fmt.Errorf("s3 put %s: %w", name, err)
}

// errS3Absent reports that an object does not exist (yet).
var errS3Absent = errors.New("s3: object absent")

// checkExisting returns errS3Absent if name does not exist, nil if it exists with exactly the
// content b and an error if it exists with different content (or cannot be read).
func (s *s3Sink) checkExisting(ctx context.Context, name string, b []byte) error {
	obj, err := s.client.GetObject(ctx, s.bucket, name, minio.GetObjectOptions{})
	if err != nil {
		return fmt.Errorf("s3 get %s: %w", name, err)
	}
	defer obj.Close()
	cur, err := io.ReadAll(io.LimitReader(obj, int64(len(b))+1))
	if err != nil {
		resp := minio.ToErrorResponse(err)
		switch {
		case resp.StatusCode == http.StatusNotFound || resp.Code == "NoSuchKey":
			return errS3Absent
		case resp.StatusCode == http.StatusForbidden:
			// No read permission: rely on the conditional write alone.
			return errS3Absent
		}
		return fmt.Errorf("s3 get %s: %w", name, err)
	}
	if !bytes.Equal(cur, b) {
		return fmt.Errorf("s3 put %s: the object already exists in the WORM bucket with different content; "+
			"refusing to overwrite it (was the local chain rewritten or a sink cursor reset?)", name)
	}
	return nil
}

func (s *s3Sink) deliver(ctx context.Context, batch []outEvent) error {
	// Checkpoints first: wait (briefly) for their RFC 3161 token so the WORM copy carries it.
	var cps []*checkpointRecord
	var keyIDs []string
	for _, e := range batch {
		switch e.Type {
		case TAuditCheckpoint:
			seq, err := strconv.ParseInt(e.SubjID, 10, 64)
			if err != nil {
				continue
			}
			c, err := scanCheckpoint(s.l.db.QueryRowContext(ctx, `SELECT `+cpCols+` FROM checkpoints WHERE seq=?`, seq))
			if err != nil {
				return fmt.Errorf("load checkpoint %d: %w", seq, err)
			}
			if c.TSAState == "pending" {
				if s.l.tsaRequested(seq) {
					return fmt.Errorf("%w: waiting for the RFC 3161 timestamp of checkpoint %d", errNotReady, seq)
				}
				// Nobody is requesting it any more (e.g. the process was killed during the
				// request and the TSA URL was removed since): deliver without a token.
				if err := s.l.failTSA(ctx, seq, ""); err != nil {
					return err
				}
				s.l.log.Warn("s3 sink: RFC 3161 timestamp stuck in pending; delivering the checkpoint without it", "seq", seq)
				c.TSAState = "failed"
			}
			cps = append(cps, c)
		case TKeyRotated:
			keyIDs = append(keyIDs, e.SubjID)
		}
	}
	// Segments: one object per segment window (default one minute).
	for i := 0; i < len(batch); {
		win := batch[i].TS.Truncate(s.segment)
		j := i
		var buf bytes.Buffer
		for j < len(batch) && batch[j].TS.Truncate(s.segment).Equal(win) {
			buf.Write(batch[j].Body)
			buf.WriteByte('\n')
			j++
		}
		if err := s.put(ctx, s3EventObject(s.prefix, win, batch[i].Seq, batch[j-1].Seq), "application/x-ndjson", buf.Bytes(), true); err != nil {
			return err
		}
		i = j
	}
	keys, err := loadKeys(ctx, s.l.db)
	if err != nil {
		return err
	}
	pubs := map[string]keyRecord{}
	for _, k := range keys {
		pubs[k.KeyID] = k
	}
	for _, id := range keyIDs {
		k, ok := pubs[id]
		if !ok {
			continue
		}
		b, _ := json.Marshal(k)
		if err := s.put(ctx, s3KeyObject(s.prefix, id), "application/json", b, true); err != nil {
			return err
		}
	}
	for _, c := range cps {
		b, _ := json.Marshal(S3CheckpointObject{Format: "ferret-checkpoint-object/v1", Checkpoint: *c, Public: pubs[c.KeyID].Public})
		if err := s.put(ctx, s3CheckpointObject(s.prefix, c.Seq), "application/json", b, true); err != nil {
			return err
		}
	}
	return nil
}

func (s *s3Sink) heartbeat(ctx context.Context, hb heartbeat) error {
	if !s.hb {
		return nil
	}
	b, _ := json.Marshal(hb)
	return s.put(ctx, s.prefix+"heartbeat.json", "application/json", b, false)
}

func (s *s3Sink) minAge() time.Duration { return s.segment }
func (s *s3Sink) detail() map[string]any {
	out := make(map[string]any, len(s.lock)+1)
	for k, v := range s.lock {
		out[k] = v
	}
	out["conditional_put"] = !s.noConditional.Load()
	return out
}
func (s *s3Sink) close() error { return nil }

// ExternalEvent is one event as stored in an external copy (a WORM segment).
type ExternalEvent struct {
	Hash   string    // the event's hash field
	Digest [32]byte  // SHA-256 of the stored event JSON (one segment line)
	TS     time.Time // the event's ts
	Object string    // where it was read from
}

// ExternalCopy is what `verify --against` read from an external WORM copy.
type ExternalCopy struct {
	Source      string
	Checkpoints []ExternalCheckpoint
	// Events holds the stored events of the segments that were downloaded (see FetchOptions).
	Events map[int64]ExternalEvent
	// MinSeq and MaxSeq are the lowest and highest event seq named by any segment object.
	MinSeq, MaxSeq int64
	// Objects is the number of objects read (oldest versions).
	Objects int
	// Findings are problems with the copy itself: overwritten or deleted objects, malformed
	// content, an unprotected bucket. They are added to the verification report.
	Findings []Finding
	Notes    []string
}

// Apply adds the copy to the verification options.
func (c *ExternalCopy) Apply(o *VerifyOptions) {
	o.External = append(o.External, c.Checkpoints...)
	o.ExternalMaxSeq = max(o.ExternalMaxSeq, c.MaxSeq)
	if c.MinSeq > 0 && (o.ExternalMinSeq == 0 || c.MinSeq < o.ExternalMinSeq) {
		o.ExternalMinSeq = c.MinSeq
	}
	if len(c.Events) > 0 {
		if o.ExternalEvents == nil {
			o.ExternalEvents = make(map[int64]ExternalEvent, len(c.Events))
		}
		for seq, e := range c.Events {
			o.ExternalEvents[seq] = e
		}
	}
	o.ExternalFindings = append(o.ExternalFindings, c.Findings...)
	o.ExternalNotes = append(o.ExternalNotes, c.Notes...)
}

// FetchOptions limits what FetchS3 downloads.
type FetchOptions struct {
	// Latest: only the newest N checkpoints (0 = all). Segments are then downloaded from the
	// oldest selected checkpoint on (or from FromSeq, whichever is later).
	Latest int
	// FromSeq, ToSeq: only segments overlapping [FromSeq, ToSeq] are downloaded and compared
	// (0 = unbounded). The listing always covers the whole prefix.
	FromSeq, ToSeq int64
	// Concurrency of the downloads (default 8).
	Concurrency int
}

type s3Version struct {
	id     string
	etag   string
	size   int64
	mod    time.Time
	marker bool
}

// FetchS3 reads the WORM copy at loc for `ferret audit verify --against`. It lists all object
// versions under the prefix: Object Lock protects versions, not keys, so a PUT to an existing key
// (a new current version) or a DELETE without version id (a delete marker) would otherwise hide
// the original. Per key the oldest version is used; additional versions with other content and
// delete markers are reported as external_mismatch. Checkpoints are returned with their signed
// payload; segments are downloaded so that every event can be compared with the local chain.
func FetchS3(ctx context.Context, loc S3Location, o FetchOptions) (*ExternalCopy, error) {
	c, err := NewS3Client(loc)
	if err != nil {
		return nil, err
	}
	prefix := normPrefix(loc.Prefix)
	src := "s3://" + loc.Bucket + "/" + prefix
	out := &ExternalCopy{Source: src, Events: map[int64]ExternalEvent{}}
	finding := func(sev, code string, seq int64, format string, args ...any) {
		out.Findings = append(out.Findings, Finding{Severity: sev, Code: code, Seq: seq, Message: fmt.Sprintf(format, args...)})
	}
	checkS3Bucket(ctx, c, loc.Bucket, src, out, finding)

	// One versioned listing of the whole prefix. S3 lists the versions of a key newest first.
	versions := map[string][]s3Version{}
	var keys []string
	for obj := range c.ListObjects(ctx, loc.Bucket, minio.ListObjectsOptions{Prefix: prefix, Recursive: true, WithVersions: true}) {
		if obj.Err != nil {
			return nil, fmt.Errorf("list versions of %s: %w", src, obj.Err)
		}
		if _, ok := versions[obj.Key]; !ok {
			keys = append(keys, obj.Key)
		}
		versions[obj.Key] = append(versions[obj.Key], s3Version{id: obj.VersionID, etag: obj.ETag, size: obj.Size, mod: obj.LastModified, marker: obj.IsDeleteMarker})
	}
	sort.Strings(keys)

	type cpObj struct {
		seq     int64
		key, id string
	}
	type segObj struct {
		first, last int64
		key, id     string
	}
	var cps []cpObj
	var segs []segObj
	unversioned := false
	for _, key := range keys {
		rel := strings.TrimPrefix(key, prefix)
		kind := ""
		var seq, first, last int64
		switch {
		case rel == "heartbeat.json":
			continue // overwritten every minute by design, not part of the WORM copy
		case strings.HasPrefix(rel, "checkpoints/"):
			v, err := strconv.ParseInt(strings.TrimSuffix(path.Base(rel), ".json"), 10, 64)
			if err != nil || !strings.HasSuffix(rel, ".json") {
				continue
			}
			kind, seq = "checkpoint", v
		case strings.HasPrefix(rel, "events/"):
			f, l, ok := parseSegmentName(rel)
			if !ok {
				continue
			}
			kind, first, last, seq = "segment", f, l, f
		case strings.HasPrefix(rel, "keys/"):
			kind = "key"
		default:
			continue
		}
		vs := versions[key]
		oldest, nData, nMarkers, distinct := -1, 0, 0, map[string]bool{}
		for i, v := range vs {
			if v.marker {
				nMarkers++
				continue
			}
			nData++
			distinct[v.etag+"/"+strconv.FormatInt(v.size, 10)] = true
			if v.id == "" || v.id == "null" {
				unversioned = true
			}
			// newest first; a later entry with the same time is older
			if oldest < 0 || !v.mod.After(vs[oldest].mod) {
				oldest = i
			}
		}
		switch {
		case oldest < 0:
			finding(FindingError, FindExternalMismatch, seq, "%s%s: only delete markers, no object version is left (the WORM object was destroyed)", src, rel)
			continue
		case nMarkers > 0:
			finding(FindingError, FindExternalMismatch, seq, "%s%s: deleted (%d delete marker(s)); a WORM object is never deleted by Ferret – using the oldest version %s of %s",
				src, rel, nMarkers, vs[oldest].id, vs[oldest].mod.UTC().Format(time.RFC3339))
		}
		switch {
		case len(distinct) > 1:
			finding(FindingError, FindExternalMismatch, seq, "%s%s: overwritten (%d versions with different content); a WORM object is written once – using the oldest version %s of %s",
				src, rel, nData, vs[oldest].id, vs[oldest].mod.UTC().Format(time.RFC3339))
		case nData > 1:
			finding(FindingWarning, FindExternalMismatch, seq, "%s%s: written %d times with identical content (redelivery without conditional write)", src, rel, nData)
		}
		id := vs[oldest].id
		if id == "null" {
			id = ""
		}
		switch kind {
		case "checkpoint":
			cps = append(cps, cpObj{seq: seq, key: key, id: id})
		case "segment":
			segs = append(segs, segObj{first: first, last: last, key: key, id: id})
			if out.MinSeq == 0 || first < out.MinSeq {
				out.MinSeq = first
			}
			out.MaxSeq = max(out.MaxSeq, last)
		}
	}
	if unversioned {
		finding(FindingError, FindExternalUnprotected, 0, "%s: objects without version id: bucket versioning is not enabled, overwrites cannot be detected", src)
	}
	sort.Slice(cps, func(i, j int) bool { return cps[i].seq < cps[j].seq })
	if o.Latest > 0 && len(cps) > o.Latest {
		cps = cps[len(cps)-o.Latest:]
		o.FromSeq = max(o.FromSeq, cps[0].seq)
	}
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].first != segs[j].first {
			return segs[i].first < segs[j].first
		}
		return segs[i].key < segs[j].key
	})
	var want []segObj
	for _, sg := range segs {
		if (o.FromSeq > 0 && sg.last < o.FromSeq) || (o.ToSeq > 0 && sg.first > o.ToSeq) {
			continue
		}
		want = append(want, sg)
	}

	// Download the oldest versions.
	type job struct {
		key, id string
		limit   int64
	}
	jobs := make([]job, 0, len(cps)+len(want))
	for _, x := range cps {
		jobs = append(jobs, job{x.key, x.id, 1 << 20})
	}
	for _, x := range want {
		jobs = append(jobs, job{x.key, x.id, 512 << 20})
	}
	bodies, err := fetchObjects(ctx, c, loc.Bucket, o.Concurrency, len(jobs), func(i int) (string, string, int64) {
		return jobs[i].key, jobs[i].id, jobs[i].limit
	})
	if err != nil {
		return nil, err
	}
	out.Objects = len(jobs)
	for i, x := range cps {
		var co S3CheckpointObject
		if err := json.Unmarshal(bodies[i], &co); err != nil || co.Format != "ferret-checkpoint-object/v1" || co.Checkpoint.Seq != x.seq {
			finding(FindingError, FindExternalMismatch, x.seq, "%s is malformed", src+strings.TrimPrefix(x.key, prefix))
			continue
		}
		out.Checkpoints = append(out.Checkpoints, ExternalCheckpoint{Source: src, Seq: x.seq, Hash: co.Checkpoint.Hash, Payload: co.Checkpoint.Payload,
			Signature: co.Checkpoint.Signature, KeyID: co.Checkpoint.KeyID})
	}
	for i, sg := range want {
		name := src + strings.TrimPrefix(sg.key, prefix)
		evs, err := parseSegment(bodies[len(cps)+i], sg.first, sg.last)
		if err != nil {
			finding(FindingError, FindExternalMismatch, sg.first, "%s: %v", name, err)
			continue
		}
		for _, e := range evs {
			e.ev.Object = name
			if prev, ok := out.Events[e.seq]; ok && prev.Digest != e.ev.Digest {
				finding(FindingError, FindExternalMismatch, e.seq, "WORM segments %s and %s disagree on event %d (two different histories were delivered)", prev.Object, name, e.seq)
				continue
			}
			if _, ok := out.Events[e.seq]; !ok {
				out.Events[e.seq] = e.ev
			}
		}
	}
	return out, nil
}

// checkS3Bucket reports whether versioning and Object Lock protect the bucket.
func checkS3Bucket(ctx context.Context, c *minio.Client, bucket, src string, out *ExternalCopy, finding func(sev, code string, seq int64, format string, args ...any)) {
	if v, err := c.GetBucketVersioning(ctx, bucket); err != nil {
		out.Notes = append(out.Notes, fmt.Sprintf("%s: cannot read the bucket versioning state (%v); grant s3:GetBucketVersioning to check it", src, err))
	} else if v.Status != "Enabled" {
		finding(FindingError, FindExternalUnprotected, 0, "%s: bucket versioning is %q, not Enabled: objects can be overwritten undetectably", src, v.Status)
	}
	enabled, mode, _, _, err := c.GetObjectLockConfig(ctx, bucket)
	switch {
	case err != nil:
		out.Notes = append(out.Notes, fmt.Sprintf("%s: cannot read the Object Lock configuration (%v); grant s3:GetBucketObjectLockConfiguration to check it", src, err))
	case enabled != "Enabled":
		finding(FindingError, FindExternalUnprotected, 0, "%s: Object Lock is not enabled on the bucket: object versions can be deleted", src)
	case mode != nil && *mode == minio.Governance:
		finding(FindingWarning, FindExternalUnprotected, 0, "%s: the bucket's default retention mode is GOVERNANCE, which s3:BypassGovernanceRetention can override; use COMPLIANCE", src)
	}
}

// fetchObjects downloads n object versions concurrently.
func fetchObjects(ctx context.Context, c *minio.Client, bucket string, conc, n int, job func(int) (key, version string, limit int64)) ([][]byte, error) {
	if conc <= 0 {
		conc = 8
	}
	out := make([][]byte, n)
	errs := make([]error, n)
	next := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < min(conc, n); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				key, version, limit := job(i)
				obj, err := c.GetObject(ctx, bucket, key, minio.GetObjectOptions{VersionID: version})
				if err == nil {
					out[i], err = io.ReadAll(io.LimitReader(obj, limit))
					obj.Close()
				}
				if err != nil {
					errs[i] = fmt.Errorf("read s3://%s/%s (version %s): %w", bucket, key, version, err)
				}
			}
		}()
	}
	for i := 0; i < n; i++ {
		select {
		case next <- i:
		case <-ctx.Done():
			close(next)
			wg.Wait()
			return nil, ctx.Err()
		}
	}
	close(next)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// parseSegmentName parses "events/YYYY/MM/DD/HHMM/<first>-<last>.jsonl".
func parseSegmentName(rel string) (first, last int64, ok bool) {
	if !strings.HasSuffix(rel, ".jsonl") || strings.Count(rel, "/") != 5 {
		return 0, 0, false
	}
	a, b, ok := strings.Cut(strings.TrimSuffix(path.Base(rel), ".jsonl"), "-")
	if !ok {
		return 0, 0, false
	}
	f, err1 := strconv.ParseInt(a, 10, 64)
	l, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || f < 1 || l < f {
		return 0, 0, false
	}
	return f, l, true
}

type segEvent struct {
	seq int64
	ev  ExternalEvent
}

// parseSegment parses a segment object: the stored events first..last, one per line.
func parseSegment(b []byte, first, last int64) ([]segEvent, error) {
	lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	if int64(len(lines)) != last-first+1 {
		return nil, fmt.Errorf("holds %d events, its name says %d–%d", len(lines), first, last)
	}
	out := make([]segEvent, 0, len(lines))
	for i, line := range lines {
		var x struct {
			Seq  int64  `json:"seq"`
			Hash string `json:"hash"`
			TS   string `json:"ts"`
		}
		if err := json.Unmarshal(line, &x); err != nil {
			return nil, fmt.Errorf("line %d is not an event: %v", i+1, err)
		}
		if x.Seq != first+int64(i) {
			return nil, fmt.Errorf("line %d holds seq %d, expected %d", i+1, x.Seq, first+int64(i))
		}
		ts, _ := time.Parse(time.RFC3339Nano, x.TS)
		out = append(out, segEvent{seq: x.Seq, ev: ExternalEvent{Hash: x.Hash, Digest: sha256.Sum256(line), TS: ts}})
	}
	return out, nil
}
