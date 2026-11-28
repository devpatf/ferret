package connector

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

// ProbeResult is the outcome of a connection test (mirrors sshd.TargetTest).
type ProbeResult struct {
	Reachable   bool
	Error       string
	HostKeyType string
	Fingerprint string
	Randomart   string
	Pinned      bool
	Mismatch    bool
	AuthOK      *bool
	Banner      string
}

// Probe connects to a target, captures its host key and banner and, if login is non-empty and the
// host key is trusted (pinned or certified), attempts to authenticate. It never sends credentials
// to an unverified host.
func (c *Connector) Probe(ctx context.Context, t *core.Target, login, sessionID string) *ProbeResult {
	res := &ProbeResult{}
	hv := &hostVerifier{target: t, probe: true}
	var banner strings.Builder
	cfg := &ssh.ClientConfig{
		User:              "ferret-probe",
		HostKeyCallback:   hv.check,
		HostKeyAlgorithms: hostKeyAlgorithms(t),
		ClientVersion:     ClientVersion,
		Timeout:           c.o.DialTimeout,
		BannerCallback: func(m string) error {
			if banner.Len() < 4096 {
				banner.WriteString(m)
			}
			return nil
		},
	}
	ApplyAlgorithms(&cfg.Config)
	tryAuth := login != "" && (len(t.HostKeyPins) > 0 || strings.TrimSpace(t.HostCA) != "")
	if tryAuth {
		auth, err := c.authMethods(ctx, Request{Target: t, Login: login, SessionID: sessionID, Permissions: core.Permissions{Shell: true}, Actor: audit.Actor{Kind: audit.ActorSystem, Name: "connection-test"}})
		if err != nil {
			res.Error = err.Error()
			tryAuth = false
		} else {
			cfg.User = login
			cfg.Auth = auth
		}
	}
	client, err := c.dial(ctx, t.HostPort(), cfg)
	if hv.presented != nil {
		res.Reachable = true
		plain := hv.presented
		if cert, ok := plain.(*ssh.Certificate); ok {
			plain = cert.Key
		}
		res.HostKeyType = plain.Type()
		res.Fingerprint = hv.presentedFP
		res.Randomart = Randomart(plain)
		res.Pinned = hv.pinned
		res.Mismatch = hv.mismatch
	}
	res.Banner = banner.String()
	switch {
	case client != nil:
		ok := true
		res.AuthOK = &ok
		client.Close()
	case err != nil && hv.presented == nil:
		res.Error = err.Error()
	case err != nil && tryAuth && hv.trusted:
		ok := false
		res.AuthOK = &ok
		res.Error = err.Error()
	case err != nil && !errors.Is(err, errProbeDone) && !strings.Contains(err.Error(), errProbeDone.Error()) && !strings.Contains(err.Error(), "unable to authenticate"):
		if res.Error == "" {
			res.Error = err.Error()
		}
	}
	if res.Mismatch && res.Error == "" {
		res.Error = ErrHostKeyMismatch.Error()
	}
	return res
}

// Randomart renders the OpenSSH "drunken bishop" visualisation of a key's SHA256 fingerprint,
// identical to `ssh-keygen -lv`.
func Randomart(k ssh.PublicKey) string {
	const (
		fldY = 9
		fldX = 17
	)
	const aug = " .o+=*BOX@%&#/^SE"
	l := len(aug) - 1
	sum := sha256.Sum256(k.Marshal())
	var field [fldX][fldY]int
	x, y := fldX/2, fldY/2
	for _, b := range sum {
		input := int(b)
		for i := 0; i < 4; i++ {
			if input&1 != 0 {
				x++
			} else {
				x--
			}
			if input&2 != 0 {
				y++
			} else {
				y--
			}
			x = max(0, min(x, fldX-1))
			y = max(0, min(y, fldY-1))
			if field[x][y] < l-2 {
				field[x][y]++
			}
			input >>= 2
		}
	}
	field[fldX/2][fldY/2] = l - 1
	field[x][y] = l

	typ, bits := keyTypeSize(k)
	title := fmt.Sprintf("[%s %d]", typ, bits)
	if len(title) > fldX-1 {
		title = fmt.Sprintf("[%s]", typ)
	}
	if len(title) > fldX {
		title = title[:fldX]
	}
	hash := "[SHA256]"
	var sb strings.Builder
	border := func(label string) {
		sb.WriteByte('+')
		pad := (fldX - len(label)) / 2
		sb.WriteString(strings.Repeat("-", pad))
		sb.WriteString(label)
		sb.WriteString(strings.Repeat("-", fldX-pad-len(label)))
		sb.WriteByte('+')
	}
	border(title)
	sb.WriteByte('\n')
	for yy := 0; yy < fldY; yy++ {
		sb.WriteByte('|')
		for xx := 0; xx < fldX; xx++ {
			sb.WriteByte(aug[min(field[xx][yy], l)])
		}
		sb.WriteString("|\n")
	}
	border(hash)
	return sb.String()
}

func keyTypeSize(k ssh.PublicKey) (string, int) {
	switch k.Type() {
	case ssh.KeyAlgoED25519:
		return "ED25519", 256
	case ssh.KeyAlgoSKED25519:
		return "ED25519-SK", 256
	case ssh.KeyAlgoECDSA256:
		return "ECDSA", 256
	case ssh.KeyAlgoECDSA384:
		return "ECDSA", 384
	case ssh.KeyAlgoECDSA521:
		return "ECDSA", 521
	case ssh.KeyAlgoSKECDSA256:
		return "ECDSA-SK", 256
	case ssh.KeyAlgoRSA:
		if cp, ok := k.(ssh.CryptoPublicKey); ok {
			if rk, ok := cp.CryptoPublicKey().(interface{ Size() int }); ok {
				return "RSA", rk.Size() * 8
			}
		}
		return "RSA", 0
	}
	return strings.ToUpper(k.Type()), 0
}
