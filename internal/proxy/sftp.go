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

	fxOK            = 0
	fxEOF           = 1
	fxOpUnsupported = 8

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
	maxSFTPDenied  = 32 // refused requests audited individually per channel; the rest is summarised
)

// sftpExtensions are the extended requests Ferret understands and lets through. Each one is parsed:
// those that change files are audited with their paths, the others are read-only lookups. Any other
// extended request (e.g. copy-file, check-file, vendor extensions) is refused by Ferret itself with
// SSH_FX_OP_UNSUPPORTED and audited with its name: the parser cannot account for what an unknown
// operation does, so it never reaches the target (fail closed). The server's VERSION advertisement
// is filtered to this list so that well-behaved clients do not try the others.
var sftpExtensions = map[string]bool{
	"posix-rename@openssh.com":       true, // audited as rename
	"hardlink@openssh.com":           true, // audited as hardlink
	"lsetstat@openssh.com":           true, // audited as setstat
	"copy-data":                      true, // audited as copy (server-side copy between two handles)
	"fsync@openssh.com":              true, // handle only, no change of content or metadata
	"statvfs@openssh.com":            true, // read-only
	"fstatvfs@openssh.com":           true, // read-only
	"limits@openssh.com":             true, // read-only
	"expand-path@openssh.com":        true, // read-only (like REALPATH)
	"home-directory":                 true, // read-only
	"users-groups-by-id@openssh.com": true, // read-only
}

var errSFTPProtocol = errors.New("sftp: protocol violation")

type sftpPending struct {
	op     string // "" for requests that are only tracked for their id
	path   string
	target string
	handle string
	offset uint64
	length uint64
	flags  uint32
	dir    bool
}

// untracked marks a pending request whose answer is not audited.
var untracked = &sftpPending{}

type sftpFile struct {
	path    string
	flags   uint32
	read    int64
	written int64
	// sequential transfer tracking for SHA-256
	rNext, wNext uint64
	rSeq, wSeq   bool
	rEOF         bool
	copied       bool // target of a server-side copy-data (content not seen by Ferret)
	rHash, wHash hash.Hash
}

// sftpParser observes an SFTP v3 byte stream in both directions and reports file operations. It
// only passes on complete packets: a request it refuses is answered by Ferret and dropped.
//
// Every request id stays pending until the server answered it. Reusing an id that is still pending
// is a protocol violation: the answers could no longer be attributed to the right request (an
// OPEN of one path would be audited under another one), so the channel fails closed.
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
	denied  int // refused requests, see maxSFTPDenied
	err     error
}

func newSFTPParser(emit func(map[string]any) error) *sftpParser {
	return &sftpParser{emit: emit, pending: map[uint32]*sftpPending{}, handles: map[string]*sftpFile{}, dirs: map[string]struct{}{}}
}

// feedClient consumes bytes sent by the client. It returns the complete request packets to
// forward to the server and Ferret's own answers to refused requests (for the client).
func (p *sftpParser) feedClient(b []byte) (fwd, reply []byte, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return nil, nil, p.err
	}
	p.cbuf = append(p.cbuf, b...)
	err = p.drain(&p.cbuf, func(raw []byte) error {
		deny, err := p.request(raw[4], raw[5:])
		if err != nil {
			return err
		}
		if deny != nil {
			reply = append(reply, deny...)
		} else {
			fwd = append(fwd, raw...)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return fwd, reply, nil
}

// feedServer consumes bytes sent by the server and returns the complete packets for the client.
func (p *sftpParser) feedServer(b []byte) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return nil, p.err
	}
	p.sbuf = append(p.sbuf, b...)
	var fwd []byte
	err := p.drain(&p.sbuf, func(raw []byte) error {
		repl, err := p.response(raw[4], raw[5:])
		if err != nil {
			return err
		}
		if repl != nil {
			fwd = append(fwd, repl...)
		} else {
			fwd = append(fwd, raw...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return fwd, nil
}

// drain hands every complete packet (with its length prefix) to handle.
func (p *sftpParser) drain(buf *[]byte, handle func(raw []byte) error) error {
	for len(*buf) >= 4 {
		n := binary.BigEndian.Uint32(*buf)
		if n < 1 || n > maxSFTPPacket {
			p.err = fmt.Errorf("%w: packet length %d", errSFTPProtocol, n)
			return p.err
		}
		if uint32(len(*buf)-4) < n {
			break
		}
		if err := handle((*buf)[:4+n]); err != nil {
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

func (p *sftpParser) addPending(id uint32, x *sftpPending) error {
	if _, dup := p.pending[id]; dup {
		return fmt.Errorf("%w: request id %d reused while pending", errSFTPProtocol, id)
	}
	if len(p.pending) >= maxSFTPPending {
		return fmt.Errorf("%w: more than %d outstanding requests", errSFTPProtocol, maxSFTPPending)
	}
	p.pending[id] = x
	return nil
}

// request handles one client packet. A non-nil deny is Ferret's answer to a refused request,
// which is then not forwarded.
func (p *sftpParser) request(typ byte, body []byte) (deny []byte, err error) {
	r := &reader{b: body}
	if !p.inited {
		if typ != fxpInit {
			return nil, fmt.Errorf("%w: expected INIT, got %d", errSFTPProtocol, typ)
		}
		p.inited = true
		return nil, nil
	}
	id := r.u32()
	if r.bad {
		return nil, errSFTPProtocol
	}
	if _, dup := p.pending[id]; dup {
		return nil, fmt.Errorf("%w: request id %d reused while pending", errSFTPProtocol, id)
	}
	var pend *sftpPending
	switch typ {
	case fxpOpen:
		path := r.path()
		flags := r.u32()
		pend = &sftpPending{op: "open", path: path, flags: flags}
	case fxpOpendir:
		pend = &sftpPending{op: "opendir", path: r.path(), dir: true}
	case fxpClose:
		h := r.str()
		if r.bad {
			return nil, errSFTPProtocol
		}
		if f, ok := p.handles[h]; ok {
			delete(p.handles, h)
			if err := p.emitFile(f, true); err != nil {
				return nil, err
			}
		}
		delete(p.dirs, h)
	case fxpRead:
		h := r.str()
		off := r.u64()
		r.u32()
		if _, ok := p.handles[h]; ok {
			pend = &sftpPending{op: "read", handle: h, offset: off}
		}
	case fxpWrite:
		h := r.str()
		off := r.u64()
		data := r.bytes()
		if r.bad {
			return nil, errSFTPProtocol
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
		pend = &sftpPending{op: "setstat", path: path, target: attrsString(a)}
	case fxpFsetstat:
		h := r.str()
		a := r.attrs()
		pend = &sftpPending{op: "setstat", path: p.handlePath(h), target: attrsString(a)}
	case fxpRemove, fxpRmdir:
		op := "remove"
		if typ == fxpRmdir {
			op = "rmdir"
		}
		pend = &sftpPending{op: op, path: r.path()}
	case fxpMkdir:
		pend = &sftpPending{op: "mkdir", path: r.path()}
	case fxpRename, fxpSymlink:
		a, b := r.path(), r.path()
		op := "rename"
		if typ == fxpSymlink {
			op = "symlink"
		}
		pend = &sftpPending{op: op, path: a, target: b}
	case fxpExtended:
		name := r.str()
		if r.bad {
			return nil, errSFTPProtocol
		}
		if !sftpExtensions[name] {
			return p.refuse(id, map[string]any{"op": "extended", "name": sanitizeName(name)})
		}
		pend = p.extended(name, r)
	case fxpLstat, fxpFstat, fxpReaddir, fxpRealpath, fxpStat, fxpReadlink:
		// read-only metadata, not audited individually
	case fxpInit, fxpVersion, fxpStatus, fxpHandle, fxpData, fxpName, fxpAttrs, fxpExtendedReply:
		return nil, fmt.Errorf("%w: unexpected request type %d", errSFTPProtocol, typ)
	default:
		// not part of SFTP v3: the target's reaction is unknown, so it never sees the request
		return p.refuse(id, map[string]any{"op": "unsupported", "type": int(typ)})
	}
	if r.bad {
		return nil, errSFTPProtocol
	}
	if pend == nil {
		pend = untracked
	}
	return nil, p.addPending(id, pend)
}

// extended parses an allowed extended request (see sftpExtensions).
func (p *sftpParser) extended(name string, r *reader) *sftpPending {
	switch name {
	case "posix-rename@openssh.com", "hardlink@openssh.com":
		a, b := r.path(), r.path()
		op := "rename"
		if name == "hardlink@openssh.com" {
			op = "hardlink"
		}
		return &sftpPending{op: op, path: a, target: b}
	case "lsetstat@openssh.com":
		path := r.path()
		a := r.attrs()
		return &sftpPending{op: "setstat", path: path, target: attrsString(a)}
	case "copy-data":
		src := r.str()
		srcOff := r.u64()
		n := r.u64()
		dst := r.str()
		r.u64()
		return &sftpPending{op: "copy", path: p.handlePath(src), target: p.handlePath(dst), handle: dst, offset: srcOff, length: n}
	case "statvfs@openssh.com", "expand-path@openssh.com":
		r.path()
	case "fsync@openssh.com", "fstatvfs@openssh.com", "home-directory":
		r.str()
	}
	return nil // read-only, answers are not audited
}

func (p *sftpParser) handlePath(h string) string {
	if f, ok := p.handles[h]; ok {
		return f.path
	}
	return "<handle>"
}

// refuse audits a request Ferret does not forward and builds its SSH_FX_OP_UNSUPPORTED answer.
func (p *sftpParser) refuse(id uint32, data map[string]any) ([]byte, error) {
	p.denied++
	if p.denied <= maxSFTPDenied {
		data["outcome"] = audit.OutcomeDenied
		data["reason"] = "not supported by Ferret"
		if err := p.emit(data); err != nil {
			return nil, err
		}
	}
	msg := "operation not permitted by Ferret"
	b := binary.BigEndian.AppendUint32(nil, uint32(1+4+4+4+len(msg)+4))
	b = append(b, fxpStatus)
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint32(b, fxOpUnsupported)
	b = binary.BigEndian.AppendUint32(b, uint32(len(msg)))
	b = append(b, msg...)
	b = binary.BigEndian.AppendUint32(b, 0) // language tag
	return b, nil
}

func sanitizeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(truncate(s, 128), "?"))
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

// response handles one server packet. A non-nil repl replaces the packet (VERSION is filtered).
func (p *sftpParser) response(typ byte, body []byte) (repl []byte, err error) {
	r := &reader{b: body}
	if typ == fxpVersion {
		if p.version != 0 {
			return nil, fmt.Errorf("%w: duplicate VERSION", errSFTPProtocol)
		}
		p.version = r.u32()
		if r.bad || p.version != 3 {
			return nil, fmt.Errorf("%w: unsupported version %d", errSFTPProtocol, p.version)
		}
		return p.filterVersion(r)
	}
	if p.version == 0 {
		return nil, fmt.Errorf("%w: response before VERSION", errSFTPProtocol)
	}
	return nil, p.answer(typ, r)
}

// filterVersion rebuilds VERSION with only the extensions Ferret lets through.
func (p *sftpParser) filterVersion(r *reader) ([]byte, error) {
	b := []byte{0, 0, 0, 0, fxpVersion}
	b = binary.BigEndian.AppendUint32(b, p.version)
	for len(r.b) > 0 {
		name, data := r.bytes(), r.bytes()
		if r.bad {
			return nil, fmt.Errorf("%w: malformed VERSION extensions", errSFTPProtocol)
		}
		if sftpExtensions[string(name)] {
			b = binary.BigEndian.AppendUint32(b, uint32(len(name)))
			b = append(b, name...)
			b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
			b = append(b, data...)
		}
	}
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	return b, nil
}

func (p *sftpParser) answer(typ byte, r *reader) error {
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
				// the file's transfers could not be attributed any more
				return fmt.Errorf("%w: more than %d open files", errSFTPProtocol, maxSFTPHandles)
			}
			if _, dup := p.handles[h]; dup {
				return fmt.Errorf("%w: handle returned twice", errSFTPProtocol)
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
				return p.emit(map[string]any{"op": "open", "path": pend.path, "flags": flagString(pend.flags), "outcome": audit.OutcomeFailure, "status": code, "message": truncate(msg, 256)})
			}
		case "setstat", "remove", "rmdir", "mkdir", "rename", "symlink", "hardlink", "copy":
			data := map[string]any{"op": pend.op, "path": pend.path, "status": code}
			if pend.op == "copy" {
				data["offset"], data["length"] = pend.offset, pend.length
				if f, ok := p.handles[pend.handle]; ok && code == fxOK {
					f.copied, f.wSeq = true, false
				}
			}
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
			return p.emit(data)
		}
	}
	return nil
}

// emitFile reports the totals of a file handle.
func (p *sftpParser) emitFile(f *sftpFile, closed bool) error {
	op := "open"
	switch {
	case f.written > 0 || f.copied:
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
	if f.copied {
		data["copied"] = true
	}
	// Whole-file transfers: sequential from offset 0 (and read up to EOF).
	if f.written > 0 && f.wSeq && f.read == 0 && !f.copied {
		data["sha256"] = hex.EncodeToString(f.wHash.Sum(nil))
	}
	if f.read > 0 && f.rSeq && f.rEOF && f.written == 0 {
		data["sha256"] = hex.EncodeToString(f.rHash.Sum(nil))
	}
	return p.emit(data)
}

// finish reports handles that were never closed (channel ended) and a summary of refused
// requests beyond those audited individually.
func (p *sftpParser) finish() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return
	}
	if p.denied > maxSFTPDenied {
		if err := p.emit(map[string]any{"op": "extended", "outcome": audit.OutcomeDenied, "reason": "not supported by Ferret", "suppressed": p.denied - maxSFTPDenied}); err != nil {
			p.err = err
			return
		}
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
