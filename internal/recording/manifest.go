package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// FormatV1 identifies the on-disk recording format (see docs/audit-format.md).
const FormatV1 = "ferret-recording/v1"

// Track names. Each track is an independent chunk chain.
const (
	TrackCast   = "cast"   // asciicast v2 stream (header line + "o"/"i"/"r" records)
	TrackEvents = "events" // Ferret side track (events.jsonl lines)
)

// ManifestFile is the name of the manifest inside a recording directory.
const ManifestFile = "manifest.json"

// Manifest describes one recording directory. It is rewritten atomically after every completed
// chunk and on seal. The manifest itself is not authenticated: its heads are anchored by the
// recording.checkpoint / recording.sealed events in the audit chain.
type Manifest struct {
	Format       string          `json:"format"`
	ID           string          `json:"id"`
	SessionID    string          `json:"session_id"`
	User         string          `json:"user,omitempty"`
	Target       string          `json:"target,omitempty"`
	Login        string          `json:"login,omitempty"`
	Mode         string          `json:"mode"`
	CaptureInput bool            `json:"capture_input"`
	Cols         int             `json:"cols"`
	Rows         int             `json:"rows"`
	Term         string          `json:"term,omitempty"`
	Started      time.Time       `json:"started"`
	Ended        *time.Time      `json:"ended,omitempty"`
	Duration     float64         `json:"duration"` // seconds from Started to the last record (or Ended)
	Cast         TrackManifest   `json:"cast"`
	Events       TrackManifest   `json:"events"`
	Checkpoints  []CheckpointRef `json:"checkpoints"`
	Sealed       bool            `json:"sealed"`
	SealedSeq    int64           `json:"sealed_seq,omitempty"`
	SealedAt     *time.Time      `json:"sealed_at,omitempty"`
	Incomplete   bool            `json:"incomplete,omitempty"` // a write error occurred; data after the last chunk may be missing
}

// TrackManifest is the chain state of one track.
type TrackManifest struct {
	Genesis string  `json:"genesis"` // h_0 (hex)
	Head    string  `json:"head"`    // h_n after the last completed chunk (hex); equals Genesis if no chunks
	Bytes   int64   `json:"bytes"`   // sum of uncompressed chunk sizes
	Chunks  []Chunk `json:"chunks"`
}

// Chunk is one completed, fsynced chunk file.
type Chunk struct {
	Index      int     `json:"index"`       // 1-based, contiguous per track
	File       string  `json:"file"`        // e.g. "cast-000001.zst"
	Size       int64   `json:"size"`        // uncompressed bytes
	StoredSize int64   `json:"stored_size"` // bytes on disk (zstd frame)
	SHA256     string  `json:"sha256"`      // SHA-256 of the uncompressed bytes (hex)
	Head       string  `json:"head"`        // h_index = SHA-256(h_{index-1} ‖ uncompressed chunk) (hex)
	TStart     float64 `json:"t_start"`     // relative time of the first record in the chunk (seconds)
	TEnd       float64 `json:"t_end"`       // relative time of the last record in the chunk (seconds)
}

// CheckpointRef records a recording.checkpoint event that anchored the heads in the audit chain.
type CheckpointRef struct {
	Seq         int64     `json:"seq"`
	At          time.Time `json:"at"`
	Head        string    `json:"head"`
	EventsHead  string    `json:"events_head"`
	Chunks      int       `json:"chunks"`
	EventChunks int       `json:"event_chunks"`
}

// Genesis returns h_0 for a track of a recording:
// SHA-256("ferret/recording/v1/" ‖ track ‖ 0x00 ‖ recording_id).
func Genesis(track, recordingID string) [32]byte {
	h := sha256.New()
	h.Write([]byte("ferret/recording/v1/" + track))
	h.Write([]byte{0})
	h.Write([]byte(recordingID))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hexHash(b [32]byte) string { return hex.EncodeToString(b[:]) }

// ReadManifest reads and decodes the manifest of a recording directory.
func ReadManifest(dir string) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("recording: manifest %s: %w", dir, err)
	}
	if m.Format != FormatV1 {
		return nil, fmt.Errorf("recording: manifest %s: unsupported format %q", dir, m.Format)
	}
	return &m, nil
}

// Walk calls fn for every recording directory below root (layout YYYY/MM/<id>/) that contains a
// manifest, in lexical (= chronological) order. Directories with an unreadable manifest are
// passed with m == nil and the read error.
func Walk(root string, fn func(dir string, m *Manifest, err error) error) error {
	years, err := readDirs(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, y := range years {
		if !isDigits(y, 4) {
			continue
		}
		months, err := readDirs(filepath.Join(root, y))
		if err != nil {
			return err
		}
		for _, mo := range months {
			if !isDigits(mo, 2) {
				continue
			}
			recs, err := readDirs(filepath.Join(root, y, mo))
			if err != nil {
				return err
			}
			for _, id := range recs {
				if !validID(id) {
					continue
				}
				dir := filepath.Join(root, y, mo, id)
				m, err := ReadManifest(dir)
				if errors.Is(err, ErrNotFound) {
					continue
				}
				if err := fn(dir, m, err); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func readDirs(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

func isDigits(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// writeFileAtomic writes data to path via temp file, fsync, rename and directory fsync.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
