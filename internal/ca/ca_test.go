package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

func newCA(t *testing.T) (*Authority, *store.Store, *secrets.Box) {
	t.Helper()
	st, err := store.OpenState(context.Background(), filepath.Join(t.TempDir(), "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := Open(context.Background(), st, box, st)
	if err != nil {
		t.Fatal(err)
	}
	return a, st, box
}

func pubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOpenPersistsKeys(t *testing.T) {
	a, st, box := newCA(t)
	b, err := Open(context.Background(), st, box, st)
	if err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2]ssh.PublicKey{
		"user":   {a.UserCAPublicKey(), b.UserCAPublicKey()},
		"host":   {a.HostCAPublicKey(), b.HostCAPublicKey()},
		"target": {a.TargetCAPublicKey(), b.TargetCAPublicKey()},
	} {
		if string(pair[0].Marshal()) != string(pair[1].Marshal()) {
			t.Errorf("%s CA changed after reopen", name)
		}
		if pair[0].Type() != ssh.KeyAlgoED25519 {
			t.Errorf("%s CA type %s", name, pair[0].Type())
		}
	}
	if string(a.UserCAPublicKey().Marshal()) == string(a.HostCAPublicKey().Marshal()) {
		t.Fatal("user and host CA must differ")
	}
	// The stored value must be encrypted with the right purpose.
	var sk storedKey
	if err := st.GetSetting(context.Background(), "ca.user", &sk); err != nil {
		t.Fatal(err)
	}
	if _, err := box.Open("ca:host", sk.Enc); err == nil {
		t.Fatal("user CA key must not decrypt with the host purpose")
	}
	wrong, _ := secrets.New(bytesOf(1, 32))
	if _, err := Open(context.Background(), st, wrong, st); err == nil {
		t.Fatal("opening with a wrong master key must fail")
	}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestTargetCert(t *testing.T) {
	a, _, _ := newCA(t)
	now := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	pub := pubKey(t)
	cases := []struct {
		name  string
		perms core.Permissions
		src   []string
		ext   []string
	}{
		{"shell", core.Permissions{Shell: true}, nil, []string{"permit-pty"}},
		{"sftp only", core.Permissions{SFTP: true}, nil, nil},
		{"forward", core.Permissions{Exec: true, LocalForward: []string{"localhost:5432"}}, []string{"192.0.2.10"}, []string{"permit-port-forwarding", "permit-pty"}},
		{"agent", core.Permissions{Shell: true, AgentForward: true, RemoteForward: true}, []string{"192.0.2.10", "2001:db8::/64"}, []string{"permit-agent-forwarding", "permit-port-forwarding", "permit-pty"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cert, err := a.IssueTargetCert(pub, "root", "s_123", c.perms, c.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			if cert.CertType != ssh.UserCert || cert.KeyId != "s_123" || len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "root" {
				t.Fatalf("bad cert fields: %+v", cert)
			}
			if got := time.Unix(int64(cert.ValidBefore), 0).Sub(now); got != 2*time.Minute {
				t.Fatalf("ttl %v", got)
			}
			if cert.Serial == 0 || cert.Serial >= 1<<63 {
				t.Fatalf("serial %d", cert.Serial)
			}
			var ext []string
			for k := range cert.Extensions {
				ext = append(ext, k)
			}
			if strings.Join(sorted(ext), ",") != strings.Join(c.ext, ",") {
				t.Fatalf("extensions %v, want %v", sorted(ext), c.ext)
			}
			src := cert.CriticalOptions["source-address"]
			if len(c.src) == 0 && src != "" || len(c.src) > 0 && src != strings.Join(c.src, ",") {
				t.Fatalf("source-address %q", src)
			}
			// a target sshd trusting the target CA accepts it
			checker := ssh.CertChecker{
				IsUserAuthority:          func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(a.TargetCAPublicKey().Marshal()) },
				Clock:                    func() time.Time { return now },
				SupportedCriticalOptions: []string{"source-address"},
			}
			if err := checker.CheckCert("root", cert); err != nil {
				t.Fatal(err)
			}
			if err := checker.CheckCert("admin", cert); err == nil {
				t.Fatal("other principal must be refused")
			}
		})
	}
	if _, err := a.IssueTargetCert(pub, "root", "s_1", core.Permissions{Shell: true}, []string{"not-an-ip"}, 0); err == nil {
		t.Fatal("invalid source address must fail")
	}
}

func sorted(s []string) []string {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s
}

func TestUserCertAndRevocation(t *testing.T) {
	a, st, _ := newCA(t)
	ctx := context.Background()
	u := &core.User{Name: "alice"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	id := &core.Identity{UserID: u.ID, UserName: "alice", ACR: "mfa", AMR: []string{"pwd", "hwk"}}
	cert, err := a.IssueUserCert(ctx, id, pubKey(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	if cert.ValidPrincipals[0] != u.ID || cert.Extensions[ExtACR] != "mfa" || cert.Extensions[ExtAMR] != "pwd,hwk" {
		t.Fatalf("bad user cert: %+v", cert)
	}
	uid, serial, ok := ParseUserKeyID(cert.KeyId)
	if !ok || uid != u.ID || serial != cert.Serial {
		t.Fatalf("key id %q", cert.KeyId)
	}
	if got := time.Unix(int64(cert.ValidBefore), 0).Sub(time.Unix(int64(cert.ValidAfter), 0)); got != 8*time.Hour+backdate {
		t.Fatalf("validity %v", got)
	}
	if !a.IsUserAuthority(cert.SignatureKey) || a.IsHostAuthority(cert.SignatureKey) {
		t.Fatal("authority check")
	}
	if a.Revoked(cert.Serial) {
		t.Fatal("fresh cert must not be revoked")
	}
	if !a.Revoked(cert.Serial + 1) {
		t.Fatal("unknown serial must count as revoked")
	}
	serials, err := a.RevokeUser(ctx, u.ID)
	if err != nil || len(serials) != 1 || serials[0] != cert.Serial {
		t.Fatalf("revoke: %v %v", serials, err)
	}
	if !a.Revoked(cert.Serial) {
		t.Fatal("revoked cert accepted")
	}
	// revocation done by another process (directly in the store) is seen too
	cert2, _ := a.IssueUserCert(ctx, id, pubKey(t), time.Hour)
	if _, err := st.RevokeUserCerts(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if !a.Revoked(cert2.Serial) {
		t.Fatal("store revocation not honoured")
	}
	if _, err := a.IssueUserCert(ctx, id, cert, 0); err == nil {
		t.Fatal("certifying a certificate must fail")
	}
}

func TestHostCertAndRotate(t *testing.T) {
	a, _, _ := newCA(t)
	pub := pubKey(t)
	cert, err := a.IssueHostCert(pub, []string{"db01.ferret"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	checker := ssh.CertChecker{IsHostAuthority: func(k ssh.PublicKey, _ string) bool { return a.IsHostAuthority(k) }}
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 22}
	if err := checker.CheckHostKey("db01.ferret:22", addr, cert); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckHostKey("db02.ferret:22", addr, cert); err == nil {
		t.Fatal("wrong host accepted")
	}
	line := KnownHostsLine(a.HostCAPublicKey(), ".ferret")
	if !strings.HasPrefix(line, "@cert-authority *.ferret ssh-ed25519 AAAA") || !strings.HasSuffix(line, " ferret-host-ca") {
		t.Fatalf("known hosts line %q", line)
	}
	if KnownHostsLine(a.HostCAPublicKey(), "corp") != strings.Replace(line, "*.ferret", "*.corp", 1) {
		t.Fatal("suffix normalisation")
	}
	old := a.HostCAPublicKey()
	if err := a.Rotate(context.Background(), Host); err != nil {
		t.Fatal(err)
	}
	if string(old.Marshal()) == string(a.HostCAPublicKey().Marshal()) {
		t.Fatal("rotate did not change the key")
	}
	if err := checker.CheckHostKey("db01.ferret:22", addr, cert); err == nil {
		t.Fatal("cert from rotated CA accepted")
	}
	if err := a.Rotate(context.Background(), "bogus"); err == nil {
		t.Fatal("unknown CA")
	}
}
