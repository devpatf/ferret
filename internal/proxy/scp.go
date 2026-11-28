package proxy

import (
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/devpatf/ferret/internal/audit"
)

// Legacy scp (`exec scp -t|-f …`) is logged best effort: the command line and the file control
// messages ("C0644 <size> <name>") found in the data stream.

type scpInfo struct {
	direction string // upload (-t) | download (-f)
	paths     []string
}

// parseSCP recognises a legacy scp server invocation.
func parseSCP(command string) *scpInfo {
	f := strings.Fields(command)
	if len(f) == 0 || (f[0] != "scp" && !strings.HasSuffix(f[0], "/scp")) {
		return nil
	}
	info := &scpInfo{}
	for _, a := range f[1:] {
		switch {
		case a == "--":
		case strings.HasPrefix(a, "-"):
			if strings.Contains(a, "t") {
				info.direction = "upload"
			}
			if strings.Contains(a, "f") {
				info.direction = "download"
			}
		default:
			if len(info.paths) < 64 {
				info.paths = append(info.paths, a)
			}
		}
	}
	if info.direction == "" {
		return nil
	}
	return info
}

type scpParser struct {
	s    *Session
	info *scpInfo

	mu   sync.Mutex
	line []byte
	skip int64 // file content bytes still to skip (incl. the trailing \0)
	dirs []string
	dead bool
}

func newSCPParser(s *Session, info *scpInfo) *scpParser { return &scpParser{s: s, info: info} }

// client/server feed the data stream; only the sending side carries control messages.
func (p *scpParser) client(b []byte) {
	if p.info.direction == "upload" {
		p.feed(b)
	}
}

func (p *scpParser) server(b []byte) {
	if p.info.direction == "download" {
		p.feed(b)
	}
}

func (p *scpParser) feed(b []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(b) > 0 && !p.dead {
		if p.skip > 0 {
			n := min(int64(len(b)), p.skip)
			p.skip -= n
			b = b[n:]
			continue
		}
		i := indexByte(b, '\n')
		if i < 0 {
			p.line = append(p.line, b...)
			if len(p.line) > 4096 {
				p.dead = true
			}
			return
		}
		p.line = append(p.line, b[:i]...)
		b = b[i+1:]
		p.control(string(p.line))
		p.line = p.line[:0]
	}
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func (p *scpParser) control(l string) {
	if l == "" {
		return
	}
	// acks (\0) may precede a control line in the same chunk
	l = strings.TrimLeft(l, "\x00")
	if l == "" {
		return
	}
	switch l[0] {
	case 'C', 'D':
		parts := strings.SplitN(l[1:], " ", 3)
		if len(parts) != 3 {
			p.dead = true
			return
		}
		size, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || size < 0 {
			p.dead = true
			return
		}
		name := truncate(parts[2], maxSFTPPath)
		full := path.Join(append(append([]string(nil), p.dirs...), name)...)
		if l[0] == 'D' {
			if len(p.dirs) < 64 {
				p.dirs = append(p.dirs, name)
			}
			return
		}
		p.skip = size + 1
		_ = p.s.event(audit.TSFTPOp, audit.SevInfo, audit.OutcomeSuccess, map[string]any{
			"protocol": "scp", "op": p.info.direction, "path": full, "bytes": size, "mode": parts[0],
		})
	case 'E':
		if len(p.dirs) > 0 {
			p.dirs = p.dirs[:len(p.dirs)-1]
		}
	case 'T':
		// times, ignore
	default:
		// errors (\1, \2) or something we do not understand: stop parsing
		if l[0] != '\x01' && l[0] != '\x02' {
			p.dead = true
		}
	}
}

func (p *scpParser) finish() {}
