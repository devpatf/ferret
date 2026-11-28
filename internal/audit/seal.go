package audit

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Forward-secure sealing (spec §9.3, docs/audit-format.md §4).
const (
	sealEvolveInfo        = "ferret/seal/evolve"
	sealFingerprintDomain = "ferret/seal/fingerprint/v1"
	sealFileFormat        = "ferret-seal-key/v1"
	verificationKeyPrefix = "fsk1"
	// DefaultEpochLength is the seal epoch length.
	DefaultEpochLength = 15 * time.Minute
	// maxEvolveSteps guards against absurd clocks (about 285 years of 15 minute epochs).
	maxEvolveSteps = 10_000_000
)

// sealState holds the current epoch key. Only the current key exists; older keys are overwritten.
type sealState struct {
	path        string
	key         []byte // K_epoch
	epoch       int64
	start       time.Time // epoch 0 begins here (whole seconds)
	length      time.Duration
	fingerprint string // fingerprint of K_0
}

type sealFile struct {
	Format       string `json:"format"`
	Epoch        int64  `json:"epoch"`
	Key          string `json:"key"`   // hex K_epoch
	Start        int64  `json:"start"` // unix seconds
	EpochSeconds int64  `json:"epoch_seconds"`
	Fingerprint  string `json:"fingerprint"`
}

// evolveKey computes K_{e+1} = HKDF-SHA-256(IKM=K_e, salt=empty, info="ferret/seal/evolve", L=32).
func evolveKey(k []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, k, nil, sealEvolveInfo, 32)
}

// SealFingerprint returns the public fingerprint of K_0: the first 16 bytes of
// SHA-256("ferret/seal/fingerprint/v1" ‖ K_0), hex encoded.
func SealFingerprint(k0 []byte) string {
	h := sha256.New()
	h.Write([]byte(sealFingerprintDomain))
	h.Write(k0)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// newSeal creates a fresh K_0 and returns the state and K_0 (which the caller shows once and then
// wipes). K_0 itself is never written to disk: the schedule starts one epoch before now, so the
// log begins in epoch 1 and seal.key holds K_1 from the first write on. A backup of seal.key
// taken at any time therefore never contains K_0, which would let its holder reseal everything.
func newSeal(path string, now time.Time, length time.Duration) (*sealState, []byte, error) {
	k0 := make([]byte, 32)
	if _, err := rand.Read(k0); err != nil {
		return nil, nil, err
	}
	k1, err := evolveKey(k0)
	if err != nil {
		wipe(k0)
		return nil, nil, err
	}
	s := &sealState{
		path:        path,
		key:         k1,
		epoch:       1,
		start:       now.UTC().Truncate(time.Second).Add(-length),
		length:      length,
		fingerprint: SealFingerprint(k0),
	}
	if err := s.write(s.key, 1); err != nil {
		wipe(k0)
		wipe(k1)
		return nil, nil, err
	}
	return s, k0, nil
}

func loadSeal(path string) (*sealState, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f sealFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("seal key %s: %w", path, err)
	}
	wipe(b)
	if f.Format != sealFileFormat {
		return nil, fmt.Errorf("seal key %s: unknown format %q", path, f.Format)
	}
	key, err := hex.DecodeString(f.Key)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("seal key %s: invalid key", path)
	}
	if f.EpochSeconds <= 0 || f.Epoch < 0 {
		return nil, fmt.Errorf("seal key %s: invalid epoch parameters", path)
	}
	return &sealState{
		path:        path,
		key:         key,
		epoch:       f.Epoch,
		start:       time.Unix(f.Start, 0).UTC(),
		length:      time.Duration(f.EpochSeconds) * time.Second,
		fingerprint: f.Fingerprint,
	}, nil
}

func (s *sealState) write(key []byte, epoch int64) error {
	f := sealFile{
		Format:       sealFileFormat,
		Epoch:        epoch,
		Key:          hex.EncodeToString(key),
		Start:        s.start.Unix(),
		EpochSeconds: int64(s.length / time.Second),
		Fingerprint:  s.fingerprint,
	}
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	defer wipe(b)
	return writeFileAtomic(s.path, append(b, '\n'), 0o600)
}

// epochAt returns the epoch for wall time t (never negative).
func (s *sealState) epochAt(t time.Time) int64 { return epochAt(s.start, s.length, t) }

func epochAt(start time.Time, length time.Duration, t time.Time) int64 {
	if t.Before(start) || length <= 0 {
		return 0
	}
	return int64(t.Sub(start) / length)
}

func (s *sealState) nextEpochAt() time.Time {
	return s.start.Add(time.Duration(s.epoch+1) * s.length)
}

// advance evolves the key forward to epoch target, persists it and forgets the old key. On error
// the state is unchanged.
func (s *sealState) advance(target int64) (int64, error) {
	if target <= s.epoch {
		return 0, nil
	}
	steps := target - s.epoch
	if steps > maxEvolveSteps {
		return 0, fmt.Errorf("seal: refusing to evolve %d epochs (clock error?)", steps)
	}
	k := append([]byte(nil), s.key...)
	for i := int64(0); i < steps; i++ {
		next, err := evolveKey(k)
		wipe(k)
		if err != nil {
			return 0, err
		}
		k = next
	}
	if err := s.write(k, target); err != nil {
		wipe(k)
		return 0, fmt.Errorf("seal: persist epoch %d: %w", target, err)
	}
	wipe(s.key)
	s.key, s.epoch = k, target
	return steps, nil
}

func (s *sealState) seal(hash string) (string, error) { return sealOf(s.key, hash) }

// FormatVerificationKey renders K_0 together with the epoch schedule as the verification key that
// is shown once at setup: "fsk1:<hex K_0>:<start unix seconds>:<epoch seconds>".
func FormatVerificationKey(k0 []byte, start time.Time, length time.Duration) string {
	return fmt.Sprintf("%s:%s:%d:%d", verificationKeyPrefix, hex.EncodeToString(k0), start.Unix(), int64(length/time.Second))
}

// VerificationKey is a parsed seal verification key. It always carries the epoch schedule: the
// schedule decides which epoch an event's timestamp belongs to (epoch_ahead), so it must come from
// the offline key, never from the data under test.
type VerificationKey struct {
	K0     []byte
	Start  time.Time
	Length time.Duration
}

// ParseVerificationKey accepts only the full verification key "fsk1:<hex K_0>:<start>:<seconds>".
// A bare K_0 is rejected: with it the epoch schedule would have to be taken from audit.db or the
// bundle, where whoever stole a later epoch key could shift it.
func ParseVerificationKey(s string) (*VerificationKey, error) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, ":")
	if len(parts) != 4 || parts[0] != verificationKeyPrefix {
		if len(s) == 64 {
			return nil, errors.New(`seal key: a bare K_0 is not accepted; use the full verification key "fsk1:<hex>:<start>:<epoch seconds>" shown at setup`)
		}
		return nil, errors.New(`seal key: expected "fsk1:<hex>:<start>:<epoch seconds>"`)
	}
	k, err := hex.DecodeString(strings.ToLower(parts[1]))
	if err != nil || len(k) != 32 {
		return nil, errors.New("seal key: invalid K_0")
	}
	start, err1 := strconv.ParseInt(parts[2], 10, 64)
	secs, err2 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || secs <= 0 || start < 0 {
		return nil, errors.New("seal key: invalid epoch schedule")
	}
	return &VerificationKey{K0: k, Start: time.Unix(start, 0).UTC(), Length: time.Duration(secs) * time.Second}, nil
}

// sealDeriver derives K_e from K_0 for offline verification, caching the last derived key.
type sealDeriver struct {
	k0    []byte
	cur   []byte
	epoch int64
}

func newSealDeriver(k0 []byte) *sealDeriver {
	return &sealDeriver{k0: k0, cur: append([]byte(nil), k0...)}
}

func (d *sealDeriver) key(epoch int64) ([]byte, error) {
	if epoch < 0 {
		return nil, errors.New("negative epoch")
	}
	if epoch < d.epoch {
		d.cur, d.epoch = append([]byte(nil), d.k0...), 0
	}
	if epoch-d.epoch > maxEvolveSteps {
		return nil, fmt.Errorf("epoch %d out of range", epoch)
	}
	for d.epoch < epoch {
		next, err := evolveKey(d.cur)
		if err != nil {
			return nil, err
		}
		d.cur = next
		d.epoch++
	}
	return d.cur, nil
}
