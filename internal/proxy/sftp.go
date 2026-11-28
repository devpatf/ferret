package proxy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
	"sync"

	"github.com/devpatf/ferret/internal/audit"
)

// SFTP v3 packet types (draft-ietf-secsh-filexfer-02).
const (
	fxpInit          = 1
	fxpVersion       = 2
	fxpOpen          = 3
	fxpClose         = 4
	fxpRead          = 5
	fxpWrite         = 6
	fxpLstat         = 7
	fxpFstat         = 8
	fxpSetstat       = 9
	fxpFsetstat      = 10
	fxpOpendir       = 11
	fxpReaddir       = 12
	fxpRemove        = 13
	fxpMkdir         = 14
	fxpRmdir         = 15
	fxpRealpath      = 16
	fxpStat          = 17
	fxpRename        = 18
	fxpReadlink      = 19
	fxpSymlink       = 20
	fxpStatus        = 101
	fxpHandle        = 102
	fxpData          = 103
	fxpName          = 104
	fxpAttrs         = 105
	fxpExtended      = 200
	fxpExtendedReply = 201

	fxOK  = 0
	fxEOF = 1

	pflagRead   = 0x01
	pflagWrite  = 0x02
	pflagAppend = 0x04
	pflagCreat  = 0x08
	pflagTrunc  = 0x10
	pflagExcl   = 0x20
)

// Limits of the passive parser. A packet larger than maxSFTPPacket cannot come from a compliant
// client or server (OpenSSH uses 256 KiB) and stops the channel (fail closed).
const (
	maxSFTPPacket  = 1 << 20
	maxSFTPPending = 8192
	maxSFTPHandles = 4096
	maxSFTPPath    = 4096
)

var errSFTPProtocol = errors.New("sftp: protocol violation")

type sftpPending struct {
	op     string
	path   string
	target string
	handle string
	offset uint64
	flags  uint32
	dir    bool
}

type sftpFile struct {
	path    string
	flags   uint32
	read    int64
	written int64
	// sequential transfer tracking for SHA-256
	rNext, wNext uint64
	rSeq, wSeq   bool
	rEOF         bool
	rHash, wHash hash.Hash
}

// sftpParser observes an SFTP v3 byte stream in both directions and reports file operations.
type sftpParser struct {
	emit func(map[string]any) error

	mu      sync.Mutex
	cbuf    []byte
	sbuf    []byte
	version uint32
	inited  bool
	pending map[uint32]*sftpPending
	handles map[string]*sftpFile
	dirs    map[string]struct{}
	dropped bool
	err     error
}

func newSFTPParser(emit func(map[string]any) error) *sftpParser {
	return &sftpParser{emit: emit, pending: map[uint32]*sftpPending{}, handles: map[string]*sftpFile{}, dirs: map[string]struct{}{}}
}

// client feeds bytes sent by the client (requests).
func (p *sftpParser) client(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	p.cbuf = append(p.cbuf, b...)
	return p.drain(&p.cbuf, p.request)
}

// server feeds bytes sent by the server (responses).
func (p *sftpParser) server(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	p.sbuf = append(p.sbuf, b...)
	return p.drain(&p.sbuf, p.response)
}

func (p *sftpParser) drain(buf *[]byte, handle func(typ byte, body []byte) error) error {
	for len(*buf) >= 4 {
		n := binary.BigEndian.Uint32(*buf)
		if n < 1 || n > maxSFTPPacket {
			p.err = fmt.Errorf("%w: packet length %d", errSFTPProtocol, n)
			return p.err
		}
		if uint32(len(*buf)-4) < n {
			break
		}
		pkt := (*buf)[4 : 4+n]
		if err := handle(pkt[0], pkt[1:]); err != nil {
			p.err = err
			return err
		}
		*buf = (*buf)[4+n:]
	}
	if len(*buf) == 0 {
		*buf = nil // release the backing array between packets
	} else if cap(*buf) > 2*maxSFTPPacket {
		*buf = append([]byte(nil), *buf...)
	}
	return nil
}

// reader is a bounds-checked SSH wire format reader.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) u32() uint32 {
	if len(r.b) < 4 {
		r.bad = true
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) u64() uint64 {
	if len(r.b) < 8 {
		r.bad = true
		return 0
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}

func (r *reader) bytes() []byte {
	n := r.u32()
	if r.bad || uint64(n) > uint64(len(r.b)) {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) str() string { return string(r.bytes()) }

func (r *reader) path() string {
	s := r.str()
	if len(s) > maxSFTPPath {
		s = s[:maxSFTPPath]
	}
	return strings.ToValidUTF8(s, "�")
}

// attrs parses an ATTRS structure and returns a summary of the fields that are set.
func (r *reader) attrs() map[string]any {
	flags := r.u32()
	out := map[string]any{}
	if flags&0x1 != 0 {
		out["size"] = r.u64()
	}
	if flags&0x2 != 0 {
		out["uid"], out["gid"] = r.u32(), r.u32()
	}
	if flags&0x4 != 0 {
		out["mode"] = fmt.Sprintf("%#o", r.u32()&0o7777)
	}
	if flags&0x8 != 0 {
		out["atime"], out["mtime"] = r.u32(), r.u32()
	}
	if flags&0x80000000 != 0 {
		n := r.u32()
		for i := uint32(0); i < n && !r.bad; i++ {
			r.bytes()
			r.bytes()
		}
	}
	return out
}

func (p *sftpParser) addPending(id uint32, x *sftpPending) {
	if len(p.pending) >= maxSFTPPending {
		p.dropped = true
		return
	}
	p.pending[id] = x
}

func (p *sftpParser) request(typ byte, body []byte) error {
	r := &reader{b: body}
	if !p.inited {
		if typ != fxpInit {
			return fmt.Errorf("%w: expected INIT, got %d", errSFTPProtocol, typ)
		}
		p.inited = true
		return nil
	}
	id := r.u32()
	switch typ {
	case fxpOpen:
		path := r.path()
		flags := r.u32()
		if r.bad {
			return errSFTPProtocol
		}
		p.addPending(id, &sftpPending{op: "open", path: path, flags: flags})
	case fxpOpendir:
		path := r.path()
		if r.bad {
			return errSFTPProtocol
		}
		p.addPending(id, &sftpPending{op: "opendir", path: path, dir: true})
	case fxpClose:
		h := r.str()
		if r.bad {
			return errSFTPProtocol
		}
		if f, ok := p.handles[h]; ok {
			delete(p.handles, h)
			if err := p.emitFile(f, true); err != nil {
				return err
			}
		}
		delete(p.dirs, h)
	case fxpRead:
		h := r.str()
		off := r.u64()
		r.u32()
		if r.bad {
			return errSFTPProtocol
		}
		if _, ok := p.handles[h]; ok {
			p.addPending(id, &sftpPending{op: "read", handle: h, offset: off})
		}
	case fxpWrite:
		h := r.str()
		off := r.u64()
		data := r.bytes()
		if r.bad {
			return errSFTPProtocol
		}
		if f, ok := p.handles[h]; ok {
			f.written += int64(len(data))
			if f.wSeq && off == f.wNext {
				f.wHash.Write(data)
				f.wNext += uint64(len(data))
			} else {
				f.wSeq = false
			}
		}
	case fxpSetstat:
		path := r.path()
		a := r.attrs()
		if r.bad {
			return errSFTPProtocol
		}
		p.addPending(id, &sftpPending{op: "setstat", path: path, target: attrsString(a)})
	case fxpFsetstat:
		h := r.str()
		a := r.attrs()
		if r.bad {
			return errSFTPProtocol
		}
		path := "<handle>"
		if f, ok := p.handles[h]; ok {
			path = f.path
		}
		p.addPending(id, &sftpPending{op: "setstat", path: path, target: attrsString(a)})
	case fxpRemove, fxpRmdir:
		path := r.path()
		if r.bad {
			return errSFTPProtocol
		}
		op := "remove"
		if typ == fxpRmdir {
			op = "rmdir"
		}
		p.addPending(id, &sftpPending{op: op, path: path})
	case fxpMkdir:
		path := r.path()
		if r.bad {
			return errSFTPProtocol
		}
		p.addPending(id, &sftpPending{op: "mkdir", path: path})
	case fxpRename, fxpSymlink:
		a, b := r.path(), r.path()
		if r.bad {
			return errSFTPProtocol
		}
		op := "rename"
		if typ == fxpSymlink {
			op = "symlink"
		}
		p.addPending(id, &sftpPending{op: op, path: a, target: b})
	case fxpExtended:
		name := r.str()
		if r.bad {
			return errSFTPProtocol
		}
		switch name {
		case "posix-rename@openssh.com", "hardlink@openssh.com":
			a, b := r.path(), r.path()
			if r.bad {
				return errSFTPProtocol
			}
			op := "rename"
			if name == "hardlink@openssh.com" {
				op = "hardlink"
			}
			p.addPending(id, &sftpPending{op: op, path: a, target: b})
		case "lsetstat@openssh.com":
			path := r.path()
			a := r.attrs()
			if r.bad {
				return errSFTPProtocol
			}
			p.addPending(id, &sftpPending{op: "setstat", path: path, target: attrsString(a)})
		}
	case fxpLstat, fxpFstat, fxpReaddir, fxpRealpath, fxpStat, fxpReadlink:
		// read-only metadata, not audited individually
	default:
		if typ == fxpInit || typ == fxpVersion || typ >= fxpStatus && typ <= fxpAttrs || typ == fxpExtendedReply {
			return fmt.Errorf("%w: unexpected request type %d", errSFTPProtocol, typ)
		}
	}
	if r.bad {
		return errSFTPProtocol
	}
	return nil
}

func attrsString(a map[string]any) string {
	var parts []string
	for _, k := range []string{"mode", "uid", "gid", "size", "atime", "mtime"} {
		if v, ok := a[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return strings.Join(parts, " ")
}

func (p *sftpParser) response(typ byte, body []byte) error {
	r := &reader{b: body}
	if typ == fxpVersion {
		if p.version != 0 {
			return fmt.Errorf("%w: duplicate VERSION", errSFTPProtocol)
		}
		p.version = r.u32()
		if r.bad || p.version != 3 {
			return fmt.Errorf("%w: unsupported version %d", errSFTPProtocol, p.version)
		}
		return nil
	}
	if p.version == 0 {
		return fmt.Errorf("%w: response before VERSION", errSFTPProtocol)
	}
	id := r.u32()
	if r.bad {
		return errSFTPProtocol
	}
	pend := p.pending[id]
	delete(p.pending, id)
	switch typ {
	case fxpHandle:
		h := r.str()
		if r.bad {
			return errSFTPProtocol
		}
		if pend == nil {
			return nil
		}
		if pend.dir {
			if len(p.dirs) < maxSFTPHandles {
				p.dirs[h] = struct{}{}
			}
			return nil
		}
		if pend.op == "open" {
			if len(p.handles) >= maxSFTPHandles {
				p.dropped = true
				return nil
			}
			p.handles[h] = &sftpFile{
				path: pend.path, flags: pend.flags, rSeq: true, wSeq: true,
				rHash: sha256.New(), wHash: sha256.New(),
			}
		}
	case fxpData:
		data := r.bytes()
		if r.bad {
			return errSFTPProtocol
		}
		if pend == nil || pend.op != "read" {
			return nil
		}
		if f, ok := p.handles[pend.handle]; ok {
			f.read += int64(len(data))
			if f.rSeq && pend.offset == f.rNext {
				f.rHash.Write(data)
				f.rNext += uint64(len(data))
			} else {
				f.rSeq = false
			}
		}
	case fxpStatus:
		code := r.u32()
		msg := r.str()
		if r.bad {
			return errSFTPProtocol
		}
		if pend == nil {
			return nil
		}
		switch pend.op {
		case "read":
			if code == fxEOF {
				if f, ok := p.handles[pend.handle]; ok && pend.offset == f.rNext {
					f.rEOF = true
				}
			}
		case "open", "opendir":
			// a successful open answers with HANDLE; a STATUS means it failed
			if pend.op == "open" {
				return p.emitOp(map[string]any{"op": "open", "path": pend.path, "flags": flagString(pend.flags), "outcome": audit.OutcomeFailure, "status": code, "message": truncate(msg, 256)})
			}
		case "setstat", "remove", "rmdir", "mkdir", "rename", "symlink", "hardlink":
			data := map[string]any{"op": pend.op, "path": pend.path, "status": code}
			if pend.target != "" {
				if pend.op == "setstat" {
					data["attrs"] = pend.target
				} else {
					data["target"] = pend.target
				}
			}
			if code == fxOK {
				data["outcome"] = audit.OutcomeSuccess
			} else {
				data["outcome"] = audit.OutcomeFailure
				data["message"] = truncate(msg, 256)
			}
			return p.emitOp(data)
		}
	}
	return nil
}

func (p *sftpParser) emitOp(data map[string]any) error {
	if p.dropped {
		data["incomplete"] = true
	}
	return p.emit(data)
}

// emitFile reports the totals of a file handle.
func (p *sftpParser) emitFile(f *sftpFile, closed bool) error {
	op := "open"
	switch {
	case f.written > 0:
		op = "write"
	case f.read > 0:
		op = "read"
	}
	data := map[string]any{
		"op": op, "path": f.path, "flags": flagString(f.flags), "bytes_read": f.read, "bytes_written": f.written,
		"outcome": audit.OutcomeSuccess,
	}
	if !closed {
		data["closed"] = false
	}
	// Whole-file transfers: sequential from offset 0 (and read up to EOF).
	if f.written > 0 && f.wSeq && f.read == 0 {
		data["sha256"] = hex.EncodeToString(f.wHash.Sum(nil))
	}
	if f.read > 0 && f.rSeq && f.rEOF && f.written == 0 {
		data["sha256"] = hex.EncodeToString(f.rHash.Sum(nil))
	}
	return p.emitOp(data)
}

// finish reports handles that were never closed (channel ended).
func (p *sftpParser) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return
	}
	for h, f := range p.handles {
		delete(p.handles, h)
		if err := p.emitFile(f, false); err != nil {
			p.err = err
			return
		}
	}
}

func flagString(f uint32) string {
	var parts []string
	for _, x := range []struct {
		bit  uint32
		name string
	}{{pflagRead, "read"}, {pflagWrite, "write"}, {pflagAppend, "append"}, {pflagCreat, "create"}, {pflagTrunc, "truncate"}, {pflagExcl, "excl"}} {
		if f&x.bit != 0 {
			parts = append(parts, x.name)
		}
	}
	return strings.Join(parts, ",")
}
