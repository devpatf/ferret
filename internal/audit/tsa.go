package audit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

const maxTSAResponse = 1 << 20

// requestTimestamp obtains an RFC 3161 TimeStampToken over SHA-256(payload) from url and returns
// the DER token and the TSA's genTime.
func requestTimestamp(ctx context.Context, client *http.Client, url string, payload []byte) ([]byte, time.Time, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, time.Time{}, err
	}
	req, err := timestamp.CreateRequest(bytes.NewReader(payload), &timestamp.RequestOptions{
		Hash: crypto.SHA256, Certificates: true, Nonce: nonce,
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(req))
	if err != nil {
		return nil, time.Time{}, err
	}
	hr.Header.Set("Content-Type", "application/timestamp-query")
	resp, err := client.Do(hr)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("TSA returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTSAResponse))
	if err != nil {
		return nil, time.Time{}, err
	}
	ts, err := timestamp.ParseResponse(body)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("TSA response: %w", err)
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0 {
		return nil, time.Time{}, errors.New("TSA response nonce mismatch")
	}
	if err := checkImprint(ts, payload); err != nil {
		return nil, time.Time{}, err
	}
	return ts.RawToken, ts.Time, nil
}

func checkImprint(ts *timestamp.Timestamp, payload []byte) error {
	if ts.HashAlgorithm != crypto.SHA256 {
		return fmt.Errorf("timestamp uses %v, expected SHA-256", ts.HashAlgorithm)
	}
	sum := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(ts.HashedMessage, sum[:]) != 1 {
		return errors.New("timestamp does not cover this checkpoint (message imprint mismatch)")
	}
	return nil
}

// VerifyTimestampToken checks an RFC 3161 token over payload: the CMS signature against the
// embedded TSA certificate, the message imprint and, if roots is non-nil, the TSA certificate chain
// (extended key usage timeStamping). It returns the TSA time.
func VerifyTimestampToken(token, payload []byte, roots *x509.CertPool) (time.Time, error) {
	ts, err := timestamp.Parse(token)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse token: %w", err)
	}
	if len(ts.Certificates) == 0 {
		return time.Time{}, errors.New("token carries no TSA certificate; signature cannot be checked")
	}
	if err := checkImprint(ts, payload); err != nil {
		return time.Time{}, err
	}
	if roots != nil {
		p7, err := pkcs7.Parse(token)
		if err != nil {
			return time.Time{}, err
		}
		leaf := p7.GetOnlySigner()
		if leaf == nil {
			return time.Time{}, errors.New("token must have exactly one signer")
		}
		inter := x509.NewCertPool()
		for _, c := range ts.Certificates {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: inter, CurrentTime: ts.Time,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		}); err != nil {
			return time.Time{}, fmt.Errorf("TSA certificate: %w", err)
		}
	}
	return ts.Time, nil
}
