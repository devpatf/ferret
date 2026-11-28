package recording

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// maxChunkSize bounds the decompressed size a verifier accepts for one chunk (decompression bomb
// guard). Writers produce chunks of about 256 KiB plus one record.
const maxChunkSize = 64 << 20

func newDecoder() (*zstd.Decoder, error) {
	return zstd.NewReader(nil,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(maxChunkSize),
		zstd.WithDecoderMaxWindow(8<<20))
}

func equalHex(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// VerifyDir verifies a recording directory without a Store: it reads manifest.json, recomputes
// both chunk chains from the chunk files and checks every chunk's size, SHA-256 and head as well
// as the track heads. It also reports chunk files on disk that the manifest does not list.
// res.OK (Status StatusUnanchored) only means the chunks are consistent with the manifest, which
// anyone with write access can recompute: the heads must then be compared with the
// recording.sealed (or latest recording.checkpoint) event in the audit chain, see VerifyAnchored.
// SealedSeq is never filled from the manifest. err is non-nil only if the manifest cannot be read.
func VerifyDir(dir string) (*VerifyResult, *Manifest, error) {
	m, err := ReadManifest(dir)
	if err != nil {
		return nil, nil, err
	}
	res := verify(dir, m)
	if res.OK {
		if err := checkUnlisted(dir, m); err != nil {
			res.OK, res.Status = false, StatusFailed
			res.Error = err.Error()
		}
	}
	return res, m, nil
}

func verify(dir string, m *Manifest) *VerifyResult {
	res := &VerifyResult{Head: m.Cast.Head, Status: StatusFailed}
	fail := func(err error) *VerifyResult {
		res.OK = false
		res.Error = err.Error()
		return res
	}
	if m.ID == "" || !validID(m.ID) {
		return fail(fmt.Errorf("manifest: invalid id %q", m.ID))
	}
	dec, err := newDecoder()
	if err != nil {
		return fail(err)
	}
	defer dec.Close()
	for _, tr := range []struct {
		name string
		t    *TrackManifest
	}{{TrackCast, &m.Cast}, {TrackEvents, &m.Events}} {
		g := Genesis(tr.name, m.ID)
		if !equalHex(tr.t.Genesis, hexHash(g)) {
			return fail(fmt.Errorf("%s: genesis mismatch (manifest belongs to another recording?)", tr.name))
		}
		head := g
		var total int64
		for i, c := range tr.t.Chunks {
			if c.Index != i+1 {
				return fail(fmt.Errorf("%s chunk %d: index %d out of order (missing or reordered chunk)", tr.name, i+1, c.Index))
			}
			if c.File != chunkFile(tr.name, c.Index) {
				return fail(fmt.Errorf("%s chunk %d: unexpected file name %q", tr.name, c.Index, c.File))
			}
			next, sum, n, err := hashChunk(dec, filepath.Join(dir, c.File), head, c.Size)
			if err != nil {
				return fail(fmt.Errorf("%s chunk %d: %w", tr.name, c.Index, err))
			}
			if n != c.Size {
				return fail(fmt.Errorf("%s chunk %d: size %d, manifest says %d", tr.name, c.Index, n, c.Size))
			}
			if !equalHex(hex.EncodeToString(sum), c.SHA256) {
				return fail(fmt.Errorf("%s chunk %d: content hash mismatch", tr.name, c.Index))
			}
			if !equalHex(hexHash(next), c.Head) {
				return fail(fmt.Errorf("%s chunk %d: chain head mismatch", tr.name, c.Index))
			}
			head = next
			total += n
			res.Chunks++
		}
		if !equalHex(hexHash(head), tr.t.Head) {
			return fail(fmt.Errorf("%s: head mismatch (manifest %s, computed %s)", tr.name, tr.t.Head, hexHash(head)))
		}
		if total != tr.t.Bytes {
			return fail(fmt.Errorf("%s: byte count %d, manifest says %d", tr.name, total, tr.t.Bytes))
		}
	}
	res.OK, res.Status = true, StatusUnanchored
	return res
}

// hashChunk decompresses one chunk file and returns h_i = SHA-256(h_{i-1} ‖ chunk), SHA-256(chunk)
// and the decompressed length.
func hashChunk(dec *zstd.Decoder, path string, prev [32]byte, want int64) ([32]byte, []byte, int64, error) {
	var out [32]byte
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil, 0, errors.New("file missing")
		}
		return out, nil, 0, err
	}
	defer f.Close()
	if err := dec.Reset(f); err != nil {
		return out, nil, 0, fmt.Errorf("decompress: %w", err)
	}
	hh := sha256.New()
	hh.Write(prev[:])
	ch := sha256.New()
	limit := want + 1
	if limit > maxChunkSize {
		limit = maxChunkSize
	}
	n, err := io.Copy(io.MultiWriter(hh, ch), io.LimitReader(dec, limit))
	if err != nil {
		return out, nil, n, fmt.Errorf("decompress: %w", err)
	}
	copy(out[:], hh.Sum(nil))
	return out, ch.Sum(nil), n, nil
}

func checkUnlisted(dir string, m *Manifest) error {
	listed := map[string]bool{}
	for _, c := range m.Cast.Chunks {
		listed[c.File] = true
	}
	for _, c := range m.Events.Chunks {
		listed[c.File] = true
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".zst") || listed[name] {
			continue
		}
		return fmt.Errorf("chunk file %s is not listed in the manifest", name)
	}
	return nil
}

// chunkReader streams the decompressed chunks of one track and checks each chunk's size and
// SHA-256 against the manifest when it ends.
type chunkReader struct {
	dir    string
	chunks []Chunk
	dec    *zstd.Decoder
	cur    int
	f      *os.File
	h      hash.Hash
	n      int64
	err    error
}

func newChunkReader(dir string, chunks []Chunk) (*chunkReader, error) {
	dec, err := newDecoder()
	if err != nil {
		return nil, err
	}
	return &chunkReader{dir: dir, chunks: chunks, dec: dec, cur: -1}, nil
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	for {
		if r.f == nil {
			r.cur++
			if r.cur >= len(r.chunks) {
				r.err = io.EOF
				return 0, io.EOF
			}
			c := r.chunks[r.cur]
			f, err := os.Open(filepath.Join(r.dir, c.File))
			if err != nil {
				r.err = fmt.Errorf("recording: chunk %s: %w", c.File, err)
				return 0, r.err
			}
			if err := r.dec.Reset(f); err != nil {
				f.Close()
				r.err = fmt.Errorf("recording: chunk %s: %w", c.File, err)
				return 0, r.err
			}
			r.f, r.h, r.n = f, sha256.New(), 0
		}
		c := r.chunks[r.cur]
		n, err := r.dec.Read(p)
		if n > 0 {
			r.h.Write(p[:n])
			r.n += int64(n)
			if r.n > c.Size {
				r.err = fmt.Errorf("recording: chunk %s: larger than manifest says", c.File)
				return 0, r.err
			}
		}
		if err == io.EOF {
			r.f.Close()
			r.f = nil
			if r.n != c.Size || !equalHex(hex.EncodeToString(r.h.Sum(nil)), c.SHA256) {
				r.err = fmt.Errorf("recording: chunk %s: integrity check failed", c.File)
				return n, r.err
			}
			if n > 0 {
				return n, nil
			}
			continue
		}
		if err != nil {
			r.err = fmt.Errorf("recording: chunk %s: %w", c.File, err)
			return n, r.err
		}
		return n, nil
	}
}

func (r *chunkReader) Close() error {
	if r.f != nil {
		r.f.Close()
		r.f = nil
	}
	r.dec.Close()
	if r.err == nil {
		r.err = errors.New("recording: reader closed")
	}
	return nil
}
