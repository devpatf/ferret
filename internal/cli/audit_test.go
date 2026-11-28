package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/recording"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

type memSettings struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memSettings) GetSetting(_ context.Context, k string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[k]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(b, v)
}

func (s *memSettings) SetSetting(_ context.Context, k string, v any) error {
	b, err := json.Marshal(v)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = b
	return err
}

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

// fixture creates a data dir with an audit log and one sealed recording.
func fixture(t *testing.T) (dataDir, sealKey, recID string) {
	ctx := context.Background()
	dataDir = t.TempDir()
	box, _ := secrets.New(make([]byte, 32))
	l, err := audit.Open(ctx, audit.Options{Path: filepath.Join(dataDir, "audit.db"), SealKeyPath: filepath.Join(dataDir, "seal.key"),
		Box: box, Settings: &memSettings{m: map[string][]byte{}}})
	if err != nil {
		t.Fatal(err)
	}
	sealKey, _ = l.SealSetup()
	rs, err := recording.New(recording.Options{Dir: filepath.Join(dataDir, "recordings"), Audit: l})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Emit(ctx, audit.Event{Type: audit.TSessionStarted, Actor: audit.Actor{Kind: audit.ActorUser, Name: "alice"},
		Subject: &audit.Subject{Kind: "target", Name: "db01", Login: "root"}, Session: "s_1"}); err != nil {
		t.Fatal(err)
	}
	rec, err := rs.Start(ctx, core.SessionMeta{SessionID: "s_1", UserName: "alice", TargetName: "db01", Login: "root",
		Spec: core.RecordingSpec{Mode: core.RecordFull}, StartedAt: time.Now(), Cols: 80, Rows: 24, Term: "xterm"})
	if err != nil {
		t.Fatal(err)
	}
	rec.Output([]byte("root@db01:~# uptime\r\n 09:14:03 up 12 days\r\n"))
	rec.Event("sftp.op", map[string]any{"op": "open", "path": "/etc/hosts"})
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	rs.Close()
	if _, err := l.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return dataDir, sealKey, rec.ID()
}

func TestAuditExportVerify(t *testing.T) {
	dataDir, sealKey, recID := fixture(t)
	bundle := filepath.Join(t.TempDir(), "all.ferret-audit")
	if out, err := run(t, "audit", "export", "--data-dir", dataDir, "--include-recordings", "-o", bundle); err != nil {
		t.Fatalf("export: %v\n%s", err, out)
	}
	out, err := run(t, "audit", "verify", bundle, "--seal-key", sealKey)
	if err != nil || !strings.Contains(out, "RESULT: OK") || !strings.Contains(out, "recording   OK "+recID) || !strings.Contains(out, "seals ") {
		t.Fatalf("verify bundle: %v\n%s", err, out)
	}
	// the audit.db itself, JSON output
	out, err = run(t, "audit", "verify", filepath.Join(dataDir, "audit.db"), "--seal-key", sealKey, "--json")
	var rep struct {
		OK            bool  `json:"ok"`
		SealsVerified int64 `json:"seals_verified"`
	}
	if err != nil || json.Unmarshal([]byte(out), &rep) != nil || !rep.OK || rep.SealsVerified == 0 {
		t.Fatalf("verify db: %v\n%s", err, out)
	}
	// wrong seal key
	parts := strings.Split(sealKey, ":")
	wrong := strings.Join([]string{parts[0], strings.Repeat("ab", 32), parts[2], parts[3]}, ":")
	if out, err := run(t, "audit", "verify", bundle, "--seal-key", wrong); err == nil || !strings.Contains(out, "seal_key_mismatch") {
		t.Fatalf("wrong seal key: %v\n%s", err, out)
	}
	// a bare K_0 is refused (the epoch schedule must come from the key)
	if out, err := run(t, "audit", "verify", bundle, "--seal-key", parts[1]); err == nil || !strings.Contains(err.Error(), "bare K_0") {
		t.Fatalf("bare K_0: %v\n%s", err, out)
	}
	// tampered recording chunk inside the data dir → new export fails verification
	chunks, _ := filepath.Glob(filepath.Join(dataDir, "recordings", "*", "*", recID, "cast-*.zst"))
	if len(chunks) == 0 {
		t.Fatal("no chunks")
	}
	b, _ := os.ReadFile(chunks[0])
	b[len(b)/2] ^= 0xff
	os.WriteFile(chunks[0], b, 0o600)
	bundle2 := filepath.Join(t.TempDir(), "tampered.ferret-audit")
	if _, err := run(t, "audit", "export", "--data-dir", dataDir, "--include-recordings", "-o", bundle2); err != nil {
		t.Fatal(err)
	}
	out, err = run(t, "audit", "verify", bundle2)
	if err == nil || !strings.Contains(out, "recording   FAILED "+recID) {
		t.Fatalf("tampered recording: %v\n%s", err, out)
	}
	// manifests only (default) still compare heads with the sealed event
	bundle3 := filepath.Join(t.TempDir(), "manifests.ferret-audit")
	run(t, "audit", "export", "--data-dir", dataDir, "-o", bundle3)
	if out, err := run(t, "audit", "verify", bundle3); err != nil || !strings.Contains(out, "(manifest, sealed at seq") {
		t.Fatalf("manifest-only: %v\n%s", err, out)
	}
}

func TestAuditTail(t *testing.T) {
	dataDir, _, _ := fixture(t)
	out, err := run(t, "audit", "tail", "--data-dir", dataDir, "-n", "3")
	if err != nil || strings.Count(out, "\n") != 3 || !strings.Contains(out, audit.TAuditCheckpoint) {
		t.Fatalf("tail: %v\n%s", err, out)
	}
	out, _ = run(t, "audit", "tail", "--data-dir", dataDir, "-n", "100", "--json")
	if !strings.Contains(out, `"type":"session.started"`) {
		t.Fatalf("tail json: %s", out)
	}
}

func TestParseWhen(t *testing.T) {
	end, _ := parseWhen("2026-11-30", true)
	if end.Format(time.RFC3339Nano) != "2026-11-30T23:59:59.999999999Z" {
		t.Fatal(end)
	}
	if _, err := parseWhen("yesterday", false); err == nil {
		t.Fatal("accepted garbage")
	}
}

// TestBundleMissingRecording (L8): a recording sealed in the range must be in the bundle unless the
// export recorded it as absent on the bastion.
func TestBundleMissingRecording(t *testing.T) {
	ctx := context.Background()
	dataDir, sealKey, recID := fixture(t)
	key, err := audit.ParseVerificationKey(sealKey)
	if err != nil {
		t.Fatal(err)
	}
	extract := func() string {
		t.Helper()
		var buf bytes.Buffer
		if err := audit.ExportDB(ctx, filepath.Join(dataDir, "audit.db"), audit.ExportOptions{IncludeRecordings: true,
			RecordingsDir: filepath.Join(dataDir, "recordings")}, &buf); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := audit.ExtractBundle(&buf, dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	check := func(dir string) (ok, failed, missing []string) {
		t.Helper()
		rep, m, err := audit.VerifyBundleDir(ctx, dir, audit.VerifyOptions{SealKey: key, CollectRecordings: true})
		if err != nil || !rep.OK {
			t.Fatalf("bundle: %v %v", err, rep.Findings)
		}
		return verifyBundleRecordings(dir, m, rep)
	}
	dir := extract()
	if ok, failed, missing := check(dir); len(ok) != 1 || len(failed)+len(missing) != 0 {
		t.Fatalf("complete bundle: %v %v %v", ok, failed, missing)
	}
	// removed from the bundle after the export
	os.RemoveAll(filepath.Join(dir, "recordings", recID))
	if _, failed, _ := check(dir); len(failed) != 1 || !strings.Contains(failed[0], "missing from the bundle") {
		t.Fatalf("removed recording: %v", failed)
	}
	// absent on the bastion at export time: reported, not a failure
	dirs, _ := filepath.Glob(filepath.Join(dataDir, "recordings", "*", "*", recID))
	os.RemoveAll(dirs[0])
	if _, failed, missing := check(extract()); len(failed) != 0 || len(missing) != 1 {
		t.Fatalf("pruned recording: %v %v", failed, missing)
	}
}
