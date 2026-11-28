// Package ca implements Ferret's three SSH certificate authorities (spec §3.4, §4.2, §12):
//
//   - user CA: certificates for Ferret users (`ferret login`), presented to Ferret's SSH frontend
//   - host CA: host certificates for Ferret itself and for intercepted ProxyJump targets (*.ferret)
//   - target CA: short-lived per-connection certificates Ferret presents to target sshds
//
// All keys are Ed25519. The private keys are stored encrypted (secrets.Box) in the settings table
// under "ca.user", "ca.host" and "ca.target" with the purposes "ca:user", "ca:host" and "ca:target".
package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

// CA names accepted by Rotate.
const (
	User   = "user"
	Host   = "host"
	Target = "target"
)

// Certificate extensions Ferret puts into user certificates to carry the authentication strength
// of the SSO login that produced them (trusted because they are signed by the user CA).
const (
	ExtACR = "acr@ferret"
	ExtAMR = "amr@ferret"
)

// Clock skew tolerance applied to ValidAfter.
const backdate = 30 * time.Second

// SettingsStore is the subset of *store.Store used to persist the CA keys.
type SettingsStore interface {
	GetSetting(ctx context.Context, key string, v any) error // store.ErrNotFound if unset
	SetSetting(ctx context.Context, key string, v any) error
}

// CertStore persists issued user certificates and their revocation state (*store.Store).
type CertStore interface {
	AddUserCert(ctx context.Context, c *store.UserCert) error
	GetUserCert(ctx context.Context, serial uint64) (*store.UserCert, error)
	RevokeUserCerts(ctx context.Context, userID string) ([]uint64, error)
}

// storedKey is the JSON value kept in settings.
type storedKey struct {
	Enc       []byte    `json:"enc"`        // sealed Ed25519 seed
	Public    string    `json:"public"`     // authorized_keys line (informational)
	CreatedAt time.Time `json:"created_at"` // creation / rotation time
}

// Authority holds the three CAs.
type Authority struct {
	settings SettingsStore
	box      *secrets.Box
	certs    CertStore

	mu      sync.RWMutex
	signers map[string]ssh.Signer
	revoked map[uint64]struct{}

	// Now is the clock (tests).
	Now func() time.Time
}

// Open loads the CA keys, creating any that do not exist yet.
func Open(ctx context.Context, settings SettingsStore, box *secrets.Box, certs CertStore) (*Authority, error) {
	if settings == nil || box == nil || certs == nil {
		return nil, errors.New("ca: settings, box and cert store are required")
	}
	a := &Authority{settings: settings, box: box, certs: certs, signers: map[string]ssh.Signer{}, revoked: map[uint64]struct{}{}, Now: time.Now}
	for _, which := range []string{User, Host, Target} {
		s, err := a.load(ctx, which)
		if errors.Is(err, store.ErrNotFound) {
			s, err = a.create(ctx, which)
		}
		if err != nil {
			return nil, fmt.Errorf("ca: %s: %w", which, err)
		}
		a.signers[which] = s
	}
	return a, nil
}

func settingKey(which string) string { return "ca." + which }
func purpose(which string) string    { return "ca:" + which }

func (a *Authority) load(ctx context.Context, which string) (ssh.Signer, error) {
	var sk storedKey
	if err := a.settings.GetSetting(ctx, settingKey(which), &sk); err != nil {
		return nil, err
	}
	seed, err := a.box.Open(purpose(which), sk.Enc)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid key length")
	}
	return ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed))
}

func (a *Authority) create(ctx context.Context, which string) (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	enc, err := a.box.Seal(purpose(which), priv.Seed())
	if err != nil {
		return nil, err
	}
	sk := storedKey{Enc: enc, Public: authorizedKey(signer.PublicKey()) + " ferret-" + which + "-ca", CreatedAt: a.now()}
	if err := a.settings.SetSetting(ctx, settingKey(which), sk); err != nil {
		return nil, err
	}
	return signer, nil
}

func (a *Authority) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Authority) signer(which string) ssh.Signer {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.signers[which]
}

// UserCAPublicKey is the key that signs user certificates (trusted by Ferret's SSH frontend).
func (a *Authority) UserCAPublicKey() ssh.PublicKey { return a.signer(User).PublicKey() }

// HostCAPublicKey is the key clients trust via "@cert-authority *.ferret" in known_hosts.
func (a *Authority) HostCAPublicKey() ssh.PublicKey { return a.signer(Host).PublicKey() }

// TargetCAPublicKey is what targets put into TrustedUserCAKeys.
func (a *Authority) TargetCAPublicKey() ssh.PublicKey { return a.signer(Target).PublicKey() }

// Serial returns a random non-zero 63-bit serial number.
func Serial() uint64 {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		if s := binary.BigEndian.Uint64(b[:]) &^ (1 << 63); s != 0 {
			return s
		}
	}
}

// UserKeyID returns the KeyId of a user certificate: "<user-id>:<serial>".
func UserKeyID(userID string, serial uint64) string {
	return userID + ":" + strconv.FormatUint(serial, 10)
}

// ParseUserKeyID splits a user certificate KeyId.
func ParseUserKeyID(keyID string) (userID string, serial uint64, ok bool) {
	i := strings.LastIndexByte(keyID, ':')
	if i <= 0 {
		return "", 0, false
	}
	s, err := strconv.ParseUint(keyID[i+1:], 10, 64)
	if err != nil {
		return "", 0, false
	}
	return keyID[:i], s, true
}

// IssueUserCert signs a user certificate for id and persists it (for revocation). ttl <= 0 uses
// config.UserCertTTL. Principals = [user id], KeyId = "<user id>:<serial>".
func (a *Authority) IssueUserCert(ctx context.Context, id *core.Identity, pub ssh.PublicKey, ttl time.Duration) (*ssh.Certificate, error) {
	if id == nil || id.UserID == "" || pub == nil {
		return nil, errors.New("ca: identity and public key are required")
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return nil, errors.New("ca: cannot certify a certificate")
	}
	if ttl <= 0 {
		ttl = config.UserCertTTL
	}
	now := a.now()
	serial := Serial()
	ext := map[string]string{
		"permit-pty":              "",
		"permit-port-forwarding":  "",
		"permit-agent-forwarding": "",
	}
	if id.ACR != "" {
		ext[ExtACR] = id.ACR
	}
	if len(id.AMR) > 0 {
		ext[ExtAMR] = strings.Join(id.AMR, ",")
	}
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           UserKeyID(id.UserID, serial),
		ValidPrincipals: []string{id.UserID},
		ValidAfter:      uint64(now.Add(-backdate).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
		Permissions:     ssh.Permissions{Extensions: ext},
	}
	if err := cert.SignCert(rand.Reader, a.signer(User)); err != nil {
		return nil, err
	}
	if err := a.certs.AddUserCert(ctx, &store.UserCert{
		Serial: serial, UserID: id.UserID, KeyFingerprint: ssh.FingerprintSHA256(pub),
		ValidAfter: time.Unix(int64(cert.ValidAfter), 0).UTC(), ValidBefore: time.Unix(int64(cert.ValidBefore), 0).UTC(),
	}); err != nil {
		return nil, fmt.Errorf("ca: persist user cert: %w", err)
	}
	return cert, nil
}

// IssueTargetCert signs the short-lived certificate Ferret presents to a target: principals =
// [login], KeyId = session id, source-address = sourceAddrs (if any) and only the extensions the
// policy permits. ttl <= 0 uses config.TargetCertTTL.
func (a *Authority) IssueTargetCert(pub ssh.PublicKey, login, sessionID string, perms core.Permissions, sourceAddrs []string, ttl time.Duration) (*ssh.Certificate, error) {
	if pub == nil || login == "" || sessionID == "" {
		return nil, errors.New("ca: public key, login and session id are required")
	}
	if ttl <= 0 {
		ttl = config.TargetCertTTL
	}
	ext := map[string]string{}
	// A PTY is needed for interactive shells and for `ssh -t host cmd`.
	if perms.Shell || perms.Exec {
		ext["permit-pty"] = ""
	}
	if len(perms.LocalForward) > 0 || perms.RemoteForward {
		ext["permit-port-forwarding"] = ""
	}
	if perms.AgentForward {
		ext["permit-agent-forwarding"] = ""
	}
	crit := map[string]string{}
	if len(sourceAddrs) > 0 {
		var parts []string
		for _, s := range sourceAddrs {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if p, err := netip.ParsePrefix(s); err == nil {
				parts = append(parts, p.String())
			} else if ip, err := netip.ParseAddr(s); err == nil {
				parts = append(parts, ip.String())
			} else {
				return nil, fmt.Errorf("ca: invalid source address %q", s)
			}
		}
		if len(parts) > 0 {
			crit["source-address"] = strings.Join(parts, ",")
		}
	}
	now := a.now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          Serial(),
		CertType:        ssh.UserCert,
		KeyId:           sessionID,
		ValidPrincipals: []string{login},
		ValidAfter:      uint64(now.Add(-backdate).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
		Permissions:     ssh.Permissions{Extensions: ext, CriticalOptions: crit},
	}
	if err := cert.SignCert(rand.Reader, a.signer(Target)); err != nil {
		return nil, err
	}
	return cert, nil
}

// IssueHostCert signs a host certificate for Ferret's own host key or an intercepted target name.
func (a *Authority) IssueHostCert(pub ssh.PublicKey, principals []string, ttl time.Duration) (*ssh.Certificate, error) {
	if pub == nil || len(principals) == 0 {
		return nil, errors.New("ca: public key and principals are required")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := a.now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          Serial(),
		CertType:        ssh.HostCert,
		KeyId:           "ferret-host:" + principals[0],
		ValidPrincipals: append([]string(nil), principals...),
		ValidAfter:      uint64(now.Add(-backdate).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
	}
	if err := cert.SignCert(rand.Reader, a.signer(Host)); err != nil {
		return nil, err
	}
	return cert, nil
}

// IsUserAuthority reports whether k is the current user CA key.
func (a *Authority) IsUserAuthority(k ssh.PublicKey) bool {
	return k != nil && bytes.Equal(k.Marshal(), a.UserCAPublicKey().Marshal())
}

// IsHostAuthority reports whether k is the current host CA key.
func (a *Authority) IsHostAuthority(k ssh.PublicKey) bool {
	return k != nil && bytes.Equal(k.Marshal(), a.HostCAPublicKey().Marshal())
}

// Revoked reports whether the user certificate with this serial must be refused. Unknown serials
// and lookup errors count as revoked (fail closed): every legitimate user certificate is
// persisted by IssueUserCert.
func (a *Authority) Revoked(serial uint64) bool {
	a.mu.RLock()
	_, r := a.revoked[serial]
	a.mu.RUnlock()
	if r {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := a.certs.GetUserCert(ctx, serial)
	if err != nil {
		return true
	}
	if c.RevokedAt != nil {
		a.mu.Lock()
		a.revoked[serial] = struct{}{}
		a.mu.Unlock()
		return true
	}
	return false
}

// RevokeUser revokes all valid certificates of a user and returns their serials.
func (a *Authority) RevokeUser(ctx context.Context, userID string) ([]uint64, error) {
	serials, err := a.certs.RevokeUserCerts(ctx, userID)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	for _, s := range serials {
		a.revoked[s] = struct{}{}
	}
	a.mu.Unlock()
	return serials, nil
}

// Rotate replaces one CA key ("user" | "host" | "target"). Certificates signed by the old key stop
// being accepted immediately (user CA) or must be re-trusted by clients/targets (host/target CA).
func (a *Authority) Rotate(ctx context.Context, which string) error {
	switch which {
	case User, Host, Target:
	default:
		return fmt.Errorf("ca: unknown authority %q", which)
	}
	s, err := a.create(ctx, which)
	if err != nil {
		return fmt.Errorf("ca: rotate %s: %w", which, err)
	}
	a.mu.Lock()
	a.signers[which] = s
	a.mu.Unlock()
	return nil
}

// KnownHostsLine returns the known_hosts line clients use to trust intercepted targets:
// "@cert-authority *.ferret ssh-ed25519 AAAA… ferret-host-ca".
func KnownHostsLine(hostCA ssh.PublicKey, jumpSuffix string) string {
	if jumpSuffix == "" {
		jumpSuffix = ".ferret"
	}
	if !strings.HasPrefix(jumpSuffix, ".") {
		jumpSuffix = "." + jumpSuffix
	}
	return "@cert-authority *" + jumpSuffix + " " + authorizedKey(hostCA) + " ferret-host-ca"
}

func authorizedKey(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}
