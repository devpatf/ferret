package audit

import (
	"bytes"
	"context"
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
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// S3 sink with Object Lock (docs/audit-format.md §6.4). Only standard S3 calls are used
// (GetObjectLockConfiguration, PutObject with retention, ListObjectsV2, GetObject), so any
// S3-compatible store with Object Lock works (AWS, MinIO, RustFS, Ceph RGW, B2).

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
	if retain {
		opts.Mode = s.mode
		opts.RetainUntilDate = time.Now().Add(s.retention).UTC().Truncate(time.Second)
	}
	_, err := s.client.PutObject(ctx, s.bucket, name, bytes.NewReader(b), int64(len(b)), opts)
	if err != nil {
		return fmt.Errorf("s3 put %s: %w", name, err)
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
				return errNotReady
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
	out := make(map[string]any, len(s.lock))
	for k, v := range s.lock {
		out[k] = v
	}
	return out
}
func (s *s3Sink) close() error { return nil }

// FetchS3 reads the WORM copy at loc for `ferret audit verify --against`: the newest `latest`
// checkpoints (all if latest <= 0) and the highest event seq stored in segments.
func FetchS3(ctx context.Context, loc S3Location, latest int) ([]ExternalCheckpoint, int64, error) {
	c, err := NewS3Client(loc)
	if err != nil {
		return nil, 0, err
	}
	prefix := normPrefix(loc.Prefix)
	src := "s3://" + loc.Bucket + "/" + prefix
	var seqs []int64
	for obj := range c.ListObjects(ctx, loc.Bucket, minio.ListObjectsOptions{Prefix: prefix + "checkpoints/", Recursive: true}) {
		if obj.Err != nil {
			return nil, 0, fmt.Errorf("list %scheckpoints/: %w", src, obj.Err)
		}
		name := strings.TrimSuffix(path.Base(obj.Key), ".json")
		if seq, err := strconv.ParseInt(name, 10, 64); err == nil {
			seqs = append(seqs, seq)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	if latest > 0 && len(seqs) > latest {
		seqs = seqs[len(seqs)-latest:]
	}
	var out []ExternalCheckpoint
	for _, seq := range seqs {
		obj, err := c.GetObject(ctx, loc.Bucket, s3CheckpointObject(prefix, seq), minio.GetObjectOptions{})
		if err != nil {
			return nil, 0, err
		}
		b, err := io.ReadAll(io.LimitReader(obj, 1<<20))
		obj.Close()
		if err != nil {
			return nil, 0, fmt.Errorf("read checkpoint %d: %w", seq, err)
		}
		var co S3CheckpointObject
		if err := json.Unmarshal(b, &co); err != nil || co.Checkpoint.Seq != seq {
			return nil, 0, fmt.Errorf("%scheckpoints/%020d.json is malformed", src, seq)
		}
		out = append(out, ExternalCheckpoint{Source: src, Seq: seq, Hash: co.Checkpoint.Hash, Payload: co.Checkpoint.Payload,
			Signature: co.Checkpoint.Signature, KeyID: co.Checkpoint.KeyID})
	}
	maxSeq, err := s3MaxEventSeq(ctx, c, loc.Bucket, prefix+"events/")
	if err != nil {
		return nil, 0, err
	}
	return out, maxSeq, nil
}

// s3MaxEventSeq descends events/YYYY/MM/DD/HHMM/ picking the greatest prefix at each level.
func s3MaxEventSeq(ctx context.Context, c *minio.Client, bucket, prefix string) (int64, error) {
	p := prefix
	for level := 0; level < 4; level++ {
		best := ""
		for obj := range c.ListObjects(ctx, bucket, minio.ListObjectsOptions{Prefix: p}) {
			if obj.Err != nil {
				return 0, obj.Err
			}
			if strings.HasSuffix(obj.Key, "/") && obj.Key > best {
				best = obj.Key
			}
		}
		if best == "" {
			return 0, nil
		}
		p = best
	}
	var maxSeq int64
	for obj := range c.ListObjects(ctx, bucket, minio.ListObjectsOptions{Prefix: p}) {
		if obj.Err != nil {
			return 0, obj.Err
		}
		name := strings.TrimSuffix(path.Base(obj.Key), ".jsonl")
		if _, last, ok := strings.Cut(name, "-"); ok {
			if v, err := strconv.ParseInt(last, 10, 64); err == nil && v > maxSeq {
				maxSeq = v
			}
		}
	}
	return maxSeq, nil
}
