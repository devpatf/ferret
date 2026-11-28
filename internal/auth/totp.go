package auth

import (
	"crypto/subtle"
	"encoding/json"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
)

const totpPeriod = 30

// totpData is the decrypted content of a TOTP factor.
type totpData struct {
	Secret   string `json:"secret"`
	LastStep int64  `json:"last_step"` // highest accepted time step (replay protection)
}

// NewTOTPKey generates a TOTP secret for account at issuer.
func NewTOTPKey(issuer, account string) (secret, url string, err error) {
	k, err := totp.Generate(totp.GenerateOpts{Issuer: issuer, AccountName: account, Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		return "", "", err
	}
	return k.Secret(), k.URL(), nil
}

// checkTOTP validates code against secret at t (±1 step) and returns the matched step. Steps at or
// below lastStep are rejected (each code is usable once).
func checkTOTP(secret, code string, t time.Time, lastStep int64) (int64, bool) {
	code = strings.TrimSpace(strings.ReplaceAll(code, " ", ""))
	if len(code) != 6 {
		return 0, false
	}
	now := t.Unix() / totpPeriod
	matched, ok := int64(0), false
	for _, d := range []int64{-1, 0, 1} {
		step := now + d
		if step <= 0 {
			continue
		}
		want, err := hotp.GenerateCodeCustom(secret, uint64(step), hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > lastStep {
			matched, ok = step, true
		}
	}
	return matched, ok
}

func encodeTOTP(d totpData) []byte { b, _ := json.Marshal(d); return b }
