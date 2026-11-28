package connector_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/connector"
	"github.com/devpatf/ferret/internal/connector/connectortest"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/secrets"
)

// fakeCA signs target certificates with a throwaway key.
type fakeCA struct {
	signer ssh.Signer
	issued []*ssh.Certificate
}

func newFakeCA(t *testing.T) *fakeCA {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCA{signer: s}
}

func (f *fakeCA) IssueTargetCert(pub ssh.PublicKey, login, sessionID string, perms core.Permissions, src []string, ttl time.Duration) (*ssh.Certificate, error) {
	c := &ssh.Certificate{
		Key: pub, CertType: ssh.UserCert, KeyId: sessionID, ValidPrincipals: []string{login}, Serial: 1,
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(2 * time.Minute).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := c.SignCert(rand.Reader, f.signer); err != nil {
		return nil, err
	}
	f.issued = append(f.issued, c)
	return c, nil
}

func box(t *testing.T) *secrets.Box {
	b, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func run(t *testing.T, c *ssh.Client, cmd string) string {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	out, err := s.Output(cmd)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestConnectCertPinned(t *testing.T) {
	ca := newFakeCA(t)
	tg := connectortest.Start(t, connectortest.Options{TrustedCA: ca.signer.PublicKey()})
	mem := &audit.Memory{}
	c := connector.New(connector.Options{CA: ca, Audit: mem})
	target := tg.CoreTarget("db01")
	target.ID = "t_1"
	cl, err := c.Connect(context.Background(), connector.Request{Target: target, Login: "root", SessionID: "s_1", Permissions: core.Permissions{Shell: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if got := run(t, cl, "echo hi"); got != "hi\n" {
		t.Fatalf("got %q", got)
	}
	if len(ca.issued) != 1 || ca.issued[0].KeyId != "s_1" {
		t.Fatalf("certs %v", ca.issued)
	}
	if ty := mem.Types(); len(ty) != 1 || ty[0] != audit.TCertIssued || mem.Events[0].Data["kind"] != "target" {
		t.Fatalf("events %v", ty)
	}
	if string(cl.ServerVersion()) == "" || !strings.HasPrefix(string(cl.ClientVersion()), "SSH-2.0-Ferret") {
		t.Fatal("version")
	}
}

func TestHostKeyChecks(t *testing.T) {
	ca := newFakeCA(t)
	_, hostCAPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostCA, _ := ssh.NewSignerFromKey(hostCAPriv)
	tg := connectortest.Start(t, connectortest.Options{TrustedCA: ca.signer.PublicKey(), HostCA: hostCA})

	t.Run("no pin refused", func(t *testing.T) {
		mem := &audit.Memory{}
		target := tg.CoreTarget("db01")
		target.HostKeyPins = nil
		_, err := connector.New(connector.Options{CA: ca, Audit: mem}).Connect(context.Background(), connector.Request{Target: target, Login: "root", SessionID: "s"})
		if !errors.Is(err, connector.ErrHostKeyUnknown) {
			t.Fatalf("err %v", err)
		}
		if len(mem.Events) != 0 {
			t.Fatal("no cert may be issued for an unverifiable host")
		}
	})
	t.Run("mismatch", func(t *testing.T) {
		mem := &audit.Memory{}
		target := tg.CoreTarget("db01")
		target.HostKeyPins = []string{"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
		_, err := connector.New(connector.Options{CA: ca, Audit: mem}).Connect(context.Background(), connector.Request{Target: target, Login: "root", SessionID: "s"})
		if !errors.Is(err, connector.ErrHostKeyMismatch) {
			t.Fatalf("err %v", err)
		}
		var found bool
		for _, e := range mem.Events {
			if e.Type == audit.THostKeyMismatch {
				found = true
				if e.Severity != audit.SevHigh || e.Data["presented"] != tg.Fingerprint() {
					t.Fatalf("event %+v", e)
				}
			}
		}
		if !found {
			t.Fatalf("no hostkey.mismatch: %v", mem.Types())
		}
	})
	t.Run("host CA", func(t *testing.T) {
		target := tg.CoreTarget("db01")
		target.HostKeyPins = nil
		target.HostCA = string(ssh.MarshalAuthorizedKey(hostCA.PublicKey()))
		cl, err := connector.New(connector.Options{CA: ca, Audit: &audit.Memory{}}).Connect(context.Background(), connector.Request{Target: target, Login: "root", SessionID: "s"})
		if err != nil {
			t.Fatal(err)
		}
		cl.Close()
	})
	t.Run("wrong host CA", func(t *testing.T) {
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		os, _ := ssh.NewSignerFromKey(other)
		target := tg.CoreTarget("db01")
		target.HostKeyPins = nil
		target.HostCA = string(ssh.MarshalAuthorizedKey(os.PublicKey()))
		mem := &audit.Memory{}
		_, err := connector.New(connector.Options{CA: ca, Audit: mem}).Connect(context.Background(), connector.Request{Target: target, Login: "root", SessionID: "s"})
		if !errors.Is(err, connector.ErrHostKeyMismatch) {
			t.Fatalf("err %v", err)
		}
	})
}

func TestKeyAndPasswordAuth(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	tg := connectortest.Start(t, connectortest.Options{AuthorizedKey: signer.PublicKey(), Password: "s3cret"})
	b := box(t)
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyTarget := tg.CoreTarget("cobalt")
	keyTarget.ID, keyTarget.Auth = "t_key", core.TargetAuthKey
	keyTarget.SecretEnc, _ = b.Seal("target-secret:t_key", encodePEM(pemBlock))
	c := connector.New(connector.Options{Box: b, Audit: &audit.Memory{}})
	cl, err := c.Connect(context.Background(), connector.Request{Target: keyTarget, Login: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	cl.Close()

	// a secret sealed for another target must not decrypt (purpose binding)
	swapped := *keyTarget
	swapped.ID = "t_other"
	if _, err := c.Connect(context.Background(), connector.Request{Target: &swapped, Login: "admin"}); err == nil {
		t.Fatal("secret of another target accepted")
	}

	pwTarget := tg.CoreTarget("hydra")
	pwTarget.ID, pwTarget.Auth = "t_pw", core.TargetAuthPassword
	pwTarget.SecretEnc, _ = b.Seal("target-secret:t_pw", []byte("s3cret"))
	cl, err = c.Connect(context.Background(), connector.Request{Target: pwTarget, Login: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	cl.Close()
	pwTarget.SecretEnc, _ = b.Seal("target-secret:t_pw", []byte("wrong"))
	if _, err := c.Connect(context.Background(), connector.Request{Target: pwTarget, Login: "admin"}); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestProbe(t *testing.T) {
	ca := newFakeCA(t)
	tg := connectortest.Start(t, connectortest.Options{TrustedCA: ca.signer.PublicKey()})
	c := connector.New(connector.Options{CA: ca, Audit: &audit.Memory{}})
	target := tg.CoreTarget("db01")
	target.HostKeyPins = nil
	r := c.Probe(context.Background(), target, "root", "probe:1")
	if !r.Reachable || r.Fingerprint != tg.Fingerprint() || r.Pinned || r.Mismatch || r.AuthOK != nil || r.HostKeyType != ssh.KeyAlgoED25519 {
		t.Fatalf("probe %+v", r)
	}
	if len(ca.issued) != 0 {
		t.Fatal("probe of an unpinned host must not issue certificates")
	}
	target.HostKeyPins = []string{tg.Fingerprint()}
	r = c.Probe(context.Background(), target, "root", "probe:2")
	if !r.Pinned || r.AuthOK == nil || !*r.AuthOK {
		t.Fatalf("probe %+v", r)
	}
	target.HostKeyPins = []string{"SHA256:other"}
	r = c.Probe(context.Background(), target, "", "probe:3")
	if !r.Mismatch || r.Error == "" {
		t.Fatalf("probe %+v", r)
	}
	target.Port = 1 // nothing listens there
	if r := c.Probe(context.Background(), target, "", ""); r.Reachable || r.Error == "" {
		t.Fatalf("probe %+v", r)
	}
}

func TestRandomartMatchesSSHKeygen(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	art := connector.Randomart(s.PublicKey())
	lines := strings.Split(art, "\n")
	if len(lines) != 11 || !strings.HasPrefix(lines[0], "+--[ED25519 256]--+") || lines[10] != "+----[SHA256]-----+" {
		t.Fatalf("randomart:\n%s", art)
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	f := filepath.Join(t.TempDir(), "k.pub")
	if err := os.WriteFile(f, ssh.MarshalAuthorizedKey(s.PublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(keygen, "-lv", "-E", "sha256", "-f", f).Output()
	if err != nil {
		t.Skip("ssh-keygen failed:", err)
	}
	want := strings.TrimSpace(string(out))
	if i := strings.Index(want, "\n"); i >= 0 {
		want = want[i+1:]
	}
	if want != art {
		t.Fatalf("randomart differs\nwant:\n%s\ngot:\n%s", want, art)
	}
}

func encodePEM(b *pem.Block) []byte { return pem.EncodeToMemory(b) }
