package cli

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/recording"
)

func init() { register(addAuditCommands) }

func addAuditCommands(root *cobra.Command) {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Export, verify and follow the tamper-evident audit log (offline, no server needed)",
	}
	cmd.AddCommand(auditExportCmd(), auditVerifyCmd(), auditTailCmd())
	root.AddCommand(cmd)
}

func defaultDataDir() string {
	if d := os.Getenv("FERRET_DATA_DIR"); d != "" {
		return d
	}
	return "/var/lib/ferret"
}

// parseWhen accepts YYYY-MM-DD (start of day UTC, or end of day if end) or RFC 3339.
func parseWhen(s string, end bool) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		if end {
			return t.Add(24*time.Hour - time.Nanosecond), nil
		}
		return t, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid time %q (use YYYY-MM-DD or RFC 3339)", s)
	}
	return t, nil
}

func auditExportCmd() *cobra.Command {
	var dataDir, from, to, out string
	var withRecordings bool
	c := &cobra.Command{
		Use:   "export",
		Short: "Write an audit bundle (tar) from <data-dir>/audit.db, read-only",
		Example: `  ferret audit export --data-dir /var/lib/ferret --from 2026-11-01 --to 2026-11-30 -o nov.ferret-audit
  ferret audit export --include-recordings -o all.ferret-audit`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f, err := parseWhen(from, false)
			if err != nil {
				return err
			}
			t, err := parseWhen(to, true)
			if err != nil {
				return err
			}
			if out == "" {
				return errors.New("-o is required")
			}
			var w io.Writer = cmd.OutOrStdout()
			var file *os.File
			if out != "-" {
				file, err = os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err != nil {
					return err
				}
				defer file.Close()
				w = file
			}
			err = audit.ExportDB(cmd.Context(), filepath.Join(dataDir, "audit.db"), audit.ExportOptions{
				From: f, To: t, IncludeRecordings: withRecordings, RecordingsDir: filepath.Join(dataDir, "recordings"),
			}, w)
			if err != nil {
				if file != nil {
					file.Close()
					os.Remove(out)
				}
				return err
			}
			if file != nil {
				if err := file.Sync(); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %s\n", out)
			}
			return nil
		},
	}
	c.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "Ferret data directory (env FERRET_DATA_DIR)")
	c.Flags().StringVar(&from, "from", "", "start (YYYY-MM-DD or RFC 3339, UTC)")
	c.Flags().StringVar(&to, "to", "", "end, inclusive (YYYY-MM-DD or RFC 3339, UTC)")
	c.Flags().StringVarP(&out, "output", "o", "", "output file (- for stdout)")
	c.Flags().BoolVar(&withRecordings, "include-recordings", false, "include the recording chunks (manifests are always included)")
	return c
}

type verifyFlags struct {
	sealKey, sealKeyFile, tsaRoots, against string
	trustKeys                               []string
	s3                                      audit.S3Location
	jsonOut                                 bool
	latest                                  int
	minRetention                            int
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func auditVerifyCmd() *cobra.Command {
	var f verifyFlags
	c := &cobra.Command{
		Use:   "verify <bundle|audit.db>",
		Short: "Verify an audit bundle or audit.db offline: chain, signatures, TSA tokens, seals, WORM copy",
		Long: `Verifies hashes, sequence, signed checkpoints, signing key endorsements and RFC 3161 tokens.
With --seal-key (the verification key shown once at setup) the forward-secure seals are checked too.
With --against s3://bucket/prefix the chain is compared with the checkpoints in the WORM bucket, which
is the only way to detect a truncated tail. Exit status 1 if any error is found.

S3 credentials: --s3-* flags or FERRET_S3_ENDPOINT, FERRET_S3_REGION, FERRET_S3_ACCESS_KEY
(AWS_ACCESS_KEY_ID), FERRET_S3_SECRET_KEY (AWS_SECRET_ACCESS_KEY). The seal key may be given as
FERRET_SEAL_KEY or --seal-key-file to keep it out of the shell history.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return runVerify(cmd, args[0], &f) },
	}
	fl := c.Flags()
	fl.StringVar(&f.sealKey, "seal-key", "", "verification key fsk1:… as shown at setup")
	fl.StringVar(&f.sealKeyFile, "seal-key-file", "", "file containing the verification key")
	fl.StringSliceVar(&f.trustKeys, "trust-key", nil, "pin an audit signing public key (base64); successors endorsed by it are trusted")
	fl.StringVar(&f.tsaRoots, "tsa-roots", "", "PEM file with trusted TSA root certificates")
	fl.StringVar(&f.against, "against", "", "compare with the WORM copy at s3://bucket/prefix")
	fl.StringVar(&f.s3.Endpoint, "s3-endpoint", "", "S3 endpoint (host:port or https://host:port)")
	fl.StringVar(&f.s3.Region, "s3-region", "", "S3 region (default us-east-1)")
	fl.StringVar(&f.s3.AccessKey, "s3-access-key", "", "S3 access key")
	fl.StringVar(&f.s3.SecretKey, "s3-secret-key", "", "S3 secret key (prefer the environment)")
	fl.BoolVar(&f.s3.Insecure, "s3-insecure", false, "plain http to the S3 endpoint")
	fl.IntVar(&f.latest, "against-latest", 0, "compare only the newest N WORM checkpoints (0 = all)")
	fl.IntVar(&f.minRetention, "min-retention-days", 0, "reject retention records that pruned with fewer days")
	fl.BoolVar(&f.jsonOut, "json", false, "print the report as JSON")
	return c
}

func runVerify(cmd *cobra.Command, input string, f *verifyFlags) error {
	ctx := cmd.Context()
	opts := audit.VerifyOptions{TrustedKeys: f.trustKeys, CollectRecordings: true, MinRetentionDays: f.minRetention}
	sk := f.sealKey
	if sk == "" && f.sealKeyFile != "" {
		b, err := os.ReadFile(f.sealKeyFile)
		if err != nil {
			return err
		}
		sk = strings.TrimSpace(string(b))
	}
	if sk == "" {
		sk = os.Getenv("FERRET_SEAL_KEY")
	}
	if sk != "" {
		k, err := audit.ParseVerificationKey(sk)
		if err != nil {
			return err
		}
		opts.SealKey = k
	}
	if f.tsaRoots != "" {
		b, err := os.ReadFile(f.tsaRoots)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return errors.New("--tsa-roots: no certificates found")
		}
		opts.TSARoots = pool
	}
	var loc *audit.S3Location
	if f.against != "" {
		u, err := url.Parse(f.against)
		if err != nil || u.Scheme != "s3" || u.Host == "" {
			return errors.New("--against must be s3://bucket/prefix")
		}
		l := f.s3
		l.Bucket, l.Prefix = u.Host, strings.TrimPrefix(u.Path, "/")
		if l.Endpoint == "" {
			l.Endpoint = firstEnv("FERRET_S3_ENDPOINT")
		}
		if l.Region == "" {
			l.Region = firstEnv("FERRET_S3_REGION", "AWS_REGION")
		}
		if l.AccessKey == "" {
			l.AccessKey = firstEnv("FERRET_S3_ACCESS_KEY", "AWS_ACCESS_KEY_ID")
		}
		if l.SecretKey == "" {
			l.SecretKey = firstEnv("FERRET_S3_SECRET_KEY", "AWS_SECRET_ACCESS_KEY")
		}
		if !l.Insecure && firstEnv("FERRET_S3_INSECURE") == "1" {
			l.Insecure = true
		}
		if l.Endpoint == "" {
			l.Endpoint = "s3.amazonaws.com"
		}
		loc = &l
	}
	// fetch reads the WORM copy, limited to the segments that can overlap the input.
	fetch := func(from, to int64) error {
		if loc == nil {
			return nil
		}
		c, err := audit.FetchS3(ctx, *loc, audit.FetchOptions{Latest: f.latest, FromSeq: from, ToSeq: to})
		if err != nil {
			return fmt.Errorf("--against: %w", err)
		}
		c.Apply(&opts)
		return nil
	}

	isDB, err := isSQLite(input)
	if err != nil {
		return err
	}
	var rep *audit.Report
	var recChecks, recErrs, recMissing []string
	if isDB {
		first, _, err := audit.SeqRange(ctx, input)
		if err != nil {
			return err
		}
		if err := fetch(max(first-1, 0), 0); err != nil {
			return err
		}
		rep, err = audit.VerifyDB(ctx, input, opts)
		if err != nil {
			return err
		}
	} else {
		dir, err := os.MkdirTemp("", "ferret-verify-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		fh, err := os.Open(input)
		if err != nil {
			return err
		}
		err = audit.ExtractBundle(fh, dir)
		fh.Close()
		if err != nil {
			return err
		}
		m, err := audit.ReadBundleManifest(dir)
		if err != nil {
			return err
		}
		if err := fetch(max(m.FirstSeq-1, 0), m.LastSeq+1); err != nil {
			return err
		}
		rep, m, err = audit.VerifyBundleDir(ctx, dir, opts)
		if err != nil {
			return err
		}
		recChecks, recErrs, recMissing = verifyBundleRecordings(dir, m, rep)
	}
	ok := rep.OK && len(recErrs) == 0
	if f.jsonOut {
		out := struct {
			*audit.Report
			OK                bool     `json:"ok"`
			RecordingsOK      []string `json:"recordings_ok,omitempty"`
			RecordingsFailed  []string `json:"recordings_failed,omitempty"`
			RecordingsMissing []string `json:"recordings_missing,omitempty"`
		}{rep, ok, recChecks, recErrs, recMissing}
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return err
		}
	} else {
		printReport(cmd.OutOrStdout(), input, rep, recChecks, recErrs, recMissing)
	}
	if !ok {
		return errors.New("verification FAILED")
	}
	return nil
}

func isSQLite(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	hdr := make([]byte, 16)
	n, _ := io.ReadFull(f, hdr)
	return bytes.Equal(hdr[:n], []byte("SQLite format 3\x00")), nil
}

// verifyBundleRecordings checks the recordings in a bundle against their recording.sealed events
// in the verified chain: chunk chains (with --include-recordings) and heads, chunk counts and sizes.
// The recording manifests are not authenticated and never decide the result.
//
// Every recording sealed in the verified range must be in the bundle, unless the export recorded it
// as absent on the bastion (missing: reported, but not a failure).
func verifyBundleRecordings(dir string, m *audit.BundleManifest, rep *audit.Report) (ok, failed, missing []string) {
	root := filepath.Join(dir, "recordings")
	entries, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, []string{err.Error()}, nil
	}
	absent := map[string]bool{}
	for _, id := range m.RecordingsMissing {
		absent[id] = true
	}
	for id, seal := range rep.Recordings {
		if _, err := os.Stat(filepath.Join(root, id, recording.ManifestFile)); err == nil {
			continue
		}
		if absent[id] {
			missing = append(missing, fmt.Sprintf("%s (sealed at seq %d): not on the bastion at export time (pruned or deleted)", id, seal.Seq))
		} else {
			failed = append(failed, fmt.Sprintf("%s: sealed at seq %d but missing from the bundle (removed after the export)", id, seal.Seq))
		}
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id := e.Name()
		rdir := filepath.Join(root, id)
		var anchors []recording.Anchor
		if seal, sealed := rep.Recordings[id]; sealed {
			anchors = append(anchors, recording.AnchorFromSeal(id, seal))
		}
		var res *recording.VerifyResult
		var man *recording.Manifest
		if m.IncludeRecordings {
			res, man, err = recording.VerifyAnchored(rdir, anchors)
		} else if man, err = recording.ReadManifest(rdir); err == nil {
			res = recording.VerifyManifest(man, anchors)
		}
		switch {
		case err != nil:
			failed = append(failed, fmt.Sprintf("%s: %v", id, err))
		case man.ID != id:
			failed = append(failed, fmt.Sprintf("%s: the manifest belongs to recording %s", id, man.ID))
		case len(anchors) == 0:
			failed = append(failed, fmt.Sprintf("%s: no recording.sealed event in the verified range", id))
		case !res.OK:
			failed = append(failed, fmt.Sprintf("%s: %s", id, res.Error))
		default:
			what := "manifest"
			if m.IncludeRecordings {
				what = "chunks"
			}
			ok = append(ok, fmt.Sprintf("%s (%s, sealed at seq %d)", id, what, res.SealedSeq))
		}
	}
	sort.Strings(ok)
	sort.Strings(failed)
	sort.Strings(missing)
	return ok, failed, missing
}

func printReport(w io.Writer, input string, r *audit.Report, recOK, recFailed, recMissing []string) {
	fmt.Fprintf(w, "Ferret audit verification: %s\n", input)
	fmt.Fprintf(w, "  events      %d (seq %d–%d), head %s\n", r.Events, r.FirstSeq, r.LastSeq, short(r.Head.Hash))
	fmt.Fprintf(w, "  checkpoints %d verified of %d, TSA tokens %d verified of %d\n", r.CheckpointsVerified, r.Checkpoints, r.TSAVerified, r.TSATokens)
	if r.SealChecked {
		fmt.Fprintf(w, "  seals       %d verified\n", r.SealsVerified)
	}
	if r.ExternalCheckpoints > 0 || r.ExternalEvents > 0 {
		fmt.Fprintf(w, "  external    %d WORM checkpoints and %d WORM events compared\n", r.ExternalCheckpoints, r.ExternalEvents)
	}
	for _, k := range r.Keys {
		state := "trusted"
		if !k.Trusted {
			state = "UNTRUSTED"
		}
		if k.Endorsed {
			state += ", endorsed by " + k.PrevKeyID
		}
		fmt.Fprintf(w, "  key         %s %s (%s)\n", k.KeyID, k.Public, state)
	}
	for _, s := range recOK {
		fmt.Fprintf(w, "  recording   OK %s\n", s)
	}
	for _, s := range recFailed {
		fmt.Fprintf(w, "  recording   FAILED %s\n", s)
	}
	for _, s := range recMissing {
		fmt.Fprintf(w, "  recording   NOT INCLUDED %s\n", s)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "  %s\n", f)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "  note: %s\n", n)
	}
	if r.OK && len(recFailed) == 0 {
		fmt.Fprintln(w, "RESULT: OK")
	} else {
		fmt.Fprintln(w, "RESULT: FAILED")
	}
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}

func auditTailCmd() *cobra.Command {
	var dataDir string
	var n int
	var follow, jsonOut bool
	c := &cobra.Command{
		Use:   "tail",
		Short: "Print the newest events of a local audit.db (read-only), optionally following it",
		RunE: func(cmd *cobra.Command, _ []string) error {
			db, err := audit.OpenReadOnly(filepath.Join(dataDir, "audit.db"))
			if err != nil {
				return err
			}
			defer db.Close()
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			return tail(ctx, db, cmd.OutOrStdout(), n, follow, jsonOut, time.Second)
		},
	}
	c.Flags().StringVar(&dataDir, "data-dir", defaultDataDir(), "Ferret data directory (env FERRET_DATA_DIR)")
	c.Flags().IntVarP(&n, "lines", "n", 20, "number of events to show first")
	c.Flags().BoolVarP(&follow, "follow", "f", false, "keep printing new events")
	c.Flags().BoolVar(&jsonOut, "json", false, "print raw event JSON lines")
	return c
}

func tail(ctx context.Context, db *sql.DB, w io.Writer, n int, follow, jsonOut bool, poll time.Duration) error {
	var last int64
	if err := db.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM events`).Scan(&last); err != nil {
		return err
	}
	after := max(last-int64(n), 0)
	for {
		rows, err := db.QueryContext(ctx, `SELECT seq, body FROM events WHERE seq > ? ORDER BY seq LIMIT 1000`, after)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		for rows.Next() {
			var body string
			if err := rows.Scan(&after, &body); err != nil {
				rows.Close()
				return err
			}
			if jsonOut {
				fmt.Fprintln(w, body)
				continue
			}
			var e audit.Event
			if json.Unmarshal([]byte(body), &e) != nil {
				continue
			}
			fmt.Fprintln(w, formatEvent(&e))
		}
		rows.Close()
		if !follow {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

func formatEvent(e *audit.Event) string {
	actor := e.Actor.Name
	if actor == "" {
		actor = e.Actor.ID
	}
	if actor == "" {
		actor = e.Actor.Kind
	}
	var subj string
	if e.Subject != nil {
		subj = e.Subject.Name
		if subj == "" {
			subj = e.Subject.ID
		}
		if e.Subject.Login != "" {
			subj = e.Subject.Login + "@" + subj
		}
	}
	s := fmt.Sprintf("%7d %s %-8s %-22s %s", e.Seq, e.TS.UTC().Format("2006-01-02T15:04:05.000Z"), e.Severity, e.Type, actor)
	if subj != "" {
		s += " → " + subj
	}
	if e.Outcome != "" {
		s += " [" + e.Outcome + "]"
	}
	return s
}
