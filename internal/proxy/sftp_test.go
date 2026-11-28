package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

// client and server feed the parser and drop what it would pass on.
func (p *sftpParser) client(b []byte) error {
	_, _, err := p.feedClient(b)
	return err
}

func (p *sftpParser) server(b []byte) error {
	_, err := p.feedServer(b)
	return err
}

type pkt struct{ b []byte }

func newPkt(typ byte) *pkt { return &pkt{b: []byte{typ}} }
func (p *pkt) u32(v uint32) *pkt {
	p.b = binary.BigEndian.AppendUint32(p.b, v)
	return p
}
func (p *pkt) u64(v uint64) *pkt {
	p.b = binary.BigEndian.AppendUint64(p.b, v)
	return p
}
func (p *pkt) str(s string) *pkt {
	p.u32(uint32(len(s)))
	p.b = append(p.b, s...)
	return p
}
func (p *pkt) wire() []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(p.b))), p.b...)
}

func TestSFTPParser(t *testing.T) {
	var events []map[string]any
	p := newSFTPParser(func(d map[string]any) error { events = append(events, d); return nil })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(p.client(newPkt(fxpInit).u32(3).wire()))
	must(p.server(newPkt(fxpVersion).u32(3).wire()))

	// upload in two sequential chunks, fed byte-split to exercise buffering
	open := newPkt(fxpOpen).u32(1).str("/tmp/a.txt").u32(pflagWrite | pflagCreat | pflagTrunc).u32(0).wire()
	for _, b := range open {
		must(p.client([]byte{b}))
	}
	must(p.server(newPkt(fxpHandle).u32(1).str("h1").wire()))
	must(p.client(append(newPkt(fxpWrite).u32(2).str("h1").u64(0).str("hello ").wire(),
		newPkt(fxpWrite).u32(3).str("h1").u64(6).str("world").wire()...)))
	must(p.client(newPkt(fxpClose).u32(4).str("h1").wire()))

	// sequential download to EOF
	must(p.client(newPkt(fxpOpen).u32(5).str("/etc/motd").u32(pflagRead).u32(0).wire()))
	must(p.server(newPkt(fxpHandle).u32(5).str("h2").wire()))
	must(p.client(newPkt(fxpRead).u32(6).str("h2").u64(0).u32(32768).wire()))
	must(p.client(newPkt(fxpRead).u32(7).str("h2").u64(3).u32(32768).wire()))
	must(p.server(newPkt(fxpData).u32(6).str("abc").wire()))
	must(p.server(newPkt(fxpStatus).u32(7).u32(fxEOF).str("EOF").str("").wire()))
	must(p.client(newPkt(fxpClose).u32(8).str("h2").wire()))

	// metadata operations
	must(p.client(newPkt(fxpRename).u32(9).str("/tmp/a.txt").str("/tmp/b.txt").wire()))
	must(p.server(newPkt(fxpStatus).u32(9).u32(fxOK).str("").str("").wire()))
	must(p.client(newPkt(fxpRemove).u32(10).str("/tmp/nope").wire()))
	must(p.server(newPkt(fxpStatus).u32(10).u32(2).str("No such file").str("").wire()))
	must(p.client(newPkt(fxpSetstat).u32(11).str("/tmp/b.txt").u32(0x4).u32(0o100600).wire()))
	must(p.server(newPkt(fxpStatus).u32(11).u32(fxOK).str("").str("").wire()))
	must(p.client(newPkt(fxpOpen).u32(12).str("/root/secret").u32(pflagRead).u32(0).wire()))
	must(p.server(newPkt(fxpStatus).u32(12).u32(3).str("Permission denied").str("").wire()))

	// a handle left open is reported at the end
	must(p.client(newPkt(fxpOpen).u32(13).str("/tmp/c").u32(pflagRead).u32(0).wire()))
	must(p.server(newPkt(fxpHandle).u32(13).str("h3").wire()))
	p.finish()

	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	want := []map[string]any{
		{"op": "write", "path": "/tmp/a.txt", "bytes_written": int64(11), "sha256": sum("hello world"), "flags": "write,create,truncate"},
		{"op": "read", "path": "/etc/motd", "bytes_read": int64(3), "sha256": sum("abc")},
		{"op": "rename", "path": "/tmp/a.txt", "target": "/tmp/b.txt", "outcome": "success"},
		{"op": "remove", "path": "/tmp/nope", "outcome": "failure"},
		{"op": "setstat", "path": "/tmp/b.txt", "attrs": "mode=0600", "outcome": "success"},
		{"op": "open", "path": "/root/secret", "outcome": "failure"},
		{"op": "open", "path": "/tmp/c", "closed": false},
	}
	if len(events) != len(want) {
		t.Fatalf("got %d events: %v", len(events), events)
	}
	for i, w := range want {
		for k, v := range w {
			if events[i][k] != v {
				t.Errorf("event %d %s = %v, want %v (%v)", i, k, events[i][k], v, events[i])
			}
		}
	}
}

// Regression test for request id reuse (review M1): two OPENs with the same id would let the
// server's answer for /etc/shadow be recorded under the second, harmless path.
func TestSFTPRequestIDReuse(t *testing.T) {
	var events []map[string]any
	p := newSFTPParser(func(d map[string]any) error { events = append(events, d); return nil })
	_ = p.client(newPkt(fxpInit).u32(3).wire())
	_ = p.server(newPkt(fxpVersion).u32(3).wire())
	fwd, _, err := p.feedClient(append(newPkt(fxpOpen).u32(7).str("/etc/shadow").u32(pflagRead).u32(0).wire(),
		newPkt(fxpOpen).u32(7).str("/tmp/harmless").u32(pflagRead).u32(0).wire()...))
	if !errors.Is(err, errSFTPProtocol) || fwd != nil {
		t.Fatalf("id reuse accepted: err=%v fwd=%d bytes", err, len(fwd))
	}
	// the channel stays failed: the answers are never attributed
	if err := p.server(newPkt(fxpHandle).u32(7).str("h1").wire()); err == nil {
		t.Fatal("parser must stay failed")
	}
	p.finish()
	if len(events) != 0 {
		t.Fatalf("events after a protocol violation: %v", events)
	}

	// an id that is only tracked for its answer (STAT) counts as pending as well
	p = newSFTPParser(func(map[string]any) error { return nil })
	_ = p.client(newPkt(fxpInit).u32(3).wire())
	_ = p.server(newPkt(fxpVersion).u32(3).wire())
	if err := p.client(newPkt(fxpStat).u32(7).str("/").wire()); err != nil {
		t.Fatal(err)
	}
	if err := p.client(newPkt(fxpOpen).u32(7).str("/etc/shadow").u32(pflagRead).u32(0).wire()); !errors.Is(err, errSFTPProtocol) {
		t.Fatalf("reuse after STAT: %v", err)
	}

	// once answered, an id may be used again
	p = newSFTPParser(func(map[string]any) error { return nil })
	_ = p.client(newPkt(fxpInit).u32(3).wire())
	_ = p.server(newPkt(fxpVersion).u32(3).wire())
	for i := 0; i < 2; i++ {
		if err := p.client(newPkt(fxpStat).u32(7).str("/").wire()); err != nil {
			t.Fatal(err)
		}
		if err := p.server(newPkt(fxpAttrs).u32(7).u32(0).wire()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSFTPExtendedRequests(t *testing.T) {
	var events []map[string]any
	p := newSFTPParser(func(d map[string]any) error { events = append(events, d); return nil })
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(p.client(newPkt(fxpInit).u32(3).wire()))
	// the advertisement is reduced to the extensions Ferret understands
	ver, err := p.feedServer(newPkt(fxpVersion).u32(3).str("posix-rename@openssh.com").str("1").
		str("copy-file").str("1").str("fsync@openssh.com").str("1").wire())
	must(err)
	if want := newPkt(fxpVersion).u32(3).str("posix-rename@openssh.com").str("1").str("fsync@openssh.com").str("1").wire(); !bytes.Equal(ver, want) {
		t.Fatalf("VERSION %x, want %x", ver, want)
	}

	// allowed extensions are forwarded and audited with their paths
	rename := newPkt(fxpExtended).u32(1).str("posix-rename@openssh.com").str("/a").str("/b").wire()
	fwd, reply, err := p.feedClient(rename)
	must(err)
	if !bytes.Equal(fwd, rename) || reply != nil {
		t.Fatalf("posix-rename not forwarded: %x %x", fwd, reply)
	}
	must(p.server(newPkt(fxpStatus).u32(1).u32(fxOK).str("").str("").wire()))
	must(p.client(newPkt(fxpExtended).u32(2).str("hardlink@openssh.com").str("/b").str("/c").wire()))
	must(p.server(newPkt(fxpStatus).u32(2).u32(fxOK).str("").str("").wire()))
	must(p.client(newPkt(fxpExtended).u32(3).str("lsetstat@openssh.com").str("/c").u32(0x4).u32(0o644).wire()))
	must(p.server(newPkt(fxpStatus).u32(3).u32(fxOK).str("").str("").wire()))
	// server-side copy between two handles
	must(p.client(newPkt(fxpOpen).u32(4).str("/etc/shadow").u32(pflagRead).u32(0).wire()))
	must(p.server(newPkt(fxpHandle).u32(4).str("hs").wire()))
	must(p.client(newPkt(fxpOpen).u32(5).str("/tmp/copy").u32(pflagWrite | pflagCreat).u32(0).wire()))
	must(p.server(newPkt(fxpHandle).u32(5).str("hd").wire()))
	must(p.client(newPkt(fxpExtended).u32(6).str("copy-data").str("hs").u64(0).u64(0).str("hd").u64(0).wire()))
	must(p.server(newPkt(fxpStatus).u32(6).u32(fxOK).str("").str("").wire()))
	must(p.client(newPkt(fxpClose).u32(7).str("hd").wire()))
	// read-only extensions pass without an event
	must(p.client(newPkt(fxpExtended).u32(8).str("statvfs@openssh.com").str("/").wire()))
	must(p.client(newPkt(fxpExtended).u32(9).str("home-directory").str("alice").wire()))

	// anything else is answered by Ferret and never reaches the target
	fwd, reply, err = p.feedClient(append(newPkt(fxpExtended).u32(10).str("copy-file").str("/etc/shadow").str("/tmp/x").u32(0).wire(),
		newPkt(50).u32(11).str("x").wire()...))
	must(err)
	if fwd != nil {
		t.Fatalf("refused request forwarded: %x", fwd)
	}
	want := append(newPkt(fxpStatus).u32(10).u32(fxOpUnsupported).str("operation not permitted by Ferret").str("").wire(),
		newPkt(fxpStatus).u32(11).u32(fxOpUnsupported).str("operation not permitted by Ferret").str("").wire()...)
	if !bytes.Equal(reply, want) {
		t.Fatalf("reply %x, want %x", reply, want)
	}
	// a refused id is not pending: it may be reused right away
	must(p.client(newPkt(fxpStat).u32(10).str("/").wire()))

	wantEv := []map[string]any{
		{"op": "rename", "path": "/a", "target": "/b", "outcome": "success"},
		{"op": "hardlink", "path": "/b", "target": "/c", "outcome": "success"},
		{"op": "setstat", "path": "/c", "attrs": "mode=0644", "outcome": "success"},
		{"op": "copy", "path": "/etc/shadow", "target": "/tmp/copy", "outcome": "success"},
		{"op": "write", "path": "/tmp/copy", "copied": true, "sha256": nil},
		{"op": "extended", "name": "copy-file", "outcome": "denied"},
		{"op": "unsupported", "type": 50, "outcome": "denied"},
	}
	if len(events) != len(wantEv) {
		t.Fatalf("got %d events: %v", len(events), events)
	}
	for i, w := range wantEv {
		for k, v := range w {
			if events[i][k] != v {
				t.Errorf("event %d %s = %v, want %v (%v)", i, k, events[i][k], v, events[i])
			}
		}
	}
}

func TestSFTPRefusedSummary(t *testing.T) {
	var events []map[string]any
	p := newSFTPParser(func(d map[string]any) error { events = append(events, d); return nil })
	_ = p.client(newPkt(fxpInit).u32(3).wire())
	_ = p.server(newPkt(fxpVersion).u32(3).wire())
	for i := 0; i < maxSFTPDenied+5; i++ {
		_, reply, err := p.feedClient(newPkt(fxpExtended).u32(uint32(i)).str("vendor@example.com").wire())
		if err != nil || reply == nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	p.finish()
	if len(events) != maxSFTPDenied+1 || events[maxSFTPDenied]["suppressed"] != 5 {
		t.Fatalf("%d events, last %v", len(events), events[len(events)-1])
	}
}

func TestSFTPParserNonSequential(t *testing.T) {
	var events []map[string]any
	p := newSFTPParser(func(d map[string]any) error { events = append(events, d); return nil })
	_ = p.client(newPkt(fxpInit).u32(3).wire())
	_ = p.server(newPkt(fxpVersion).u32(3).wire())
	_ = p.client(newPkt(fxpOpen).u32(1).str("f").u32(pflagWrite).u32(0).wire())
	_ = p.server(newPkt(fxpHandle).u32(1).str("h").wire())
	_ = p.client(newPkt(fxpWrite).u32(2).str("h").u64(100).str("x").wire())
	_ = p.client(newPkt(fxpClose).u32(3).str("h").wire())
	if len(events) != 1 || events[0]["sha256"] != nil || events[0]["bytes_written"] != int64(1) {
		t.Fatalf("%v", events)
	}
}

func TestSFTPParserRejects(t *testing.T) {
	cases := map[string]func(p *sftpParser) error{
		"no init": func(p *sftpParser) error { return p.client(newPkt(fxpOpen).u32(1).str("x").u32(1).u32(0).wire()) },
		"huge packet": func(p *sftpParser) error {
			return p.client(binary.BigEndian.AppendUint32(nil, maxSFTPPacket+1))
		},
		"zero length": func(p *sftpParser) error { return p.client([]byte{0, 0, 0, 0}) },
		"version 6": func(p *sftpParser) error {
			_ = p.client(newPkt(fxpInit).u32(6).wire())
			return p.server(newPkt(fxpVersion).u32(6).wire())
		},
		"truncated field": func(p *sftpParser) error {
			_ = p.client(newPkt(fxpInit).u32(3).wire())
			return p.client(newPkt(fxpOpen).u32(1).u32(1000).wire())
		},
		"too many outstanding": func(p *sftpParser) error {
			_ = p.client(newPkt(fxpInit).u32(3).wire())
			for i := uint32(0); i <= maxSFTPPending; i++ {
				if err := p.client(newPkt(fxpStat).u32(i).str("/").wire()); err != nil {
					return err
				}
			}
			return nil
		},
		"handle twice": func(p *sftpParser) error {
			_ = p.client(newPkt(fxpInit).u32(3).wire())
			_ = p.server(newPkt(fxpVersion).u32(3).wire())
			_ = p.client(append(newPkt(fxpOpen).u32(1).str("/a").u32(1).u32(0).wire(), newPkt(fxpOpen).u32(2).str("/b").u32(1).u32(0).wire()...))
			_ = p.server(newPkt(fxpHandle).u32(1).str("h").wire())
			return p.server(newPkt(fxpHandle).u32(2).str("h").wire())
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			p := newSFTPParser(func(map[string]any) error { return nil })
			if err := f(p); err == nil {
				t.Fatal("expected a protocol error")
			}
			if err := p.client([]byte{0}); err == nil {
				t.Fatal("parser must stay failed")
			}
		})
	}
}

func FuzzSFTPParser(f *testing.F) {
	f.Add(newPkt(fxpInit).u32(3).wire(), newPkt(fxpVersion).u32(3).wire())
	f.Add(append(newPkt(fxpInit).u32(3).wire(), newPkt(fxpOpen).u32(1).str("/a").u32(2).u32(0).wire()...),
		append(newPkt(fxpVersion).u32(3).wire(), newPkt(fxpHandle).u32(1).str("h").wire()...))
	f.Fuzz(func(t *testing.T, c, s []byte) {
		p := newSFTPParser(func(map[string]any) error { return nil })
		for len(c) > 0 || len(s) > 0 {
			n := min(len(c), 7)
			_ = p.client(c[:n])
			c = c[n:]
			m := min(len(s), 5)
			_ = p.server(s[:m])
			s = s[m:]
		}
		p.finish()
		if len(p.cbuf) > maxSFTPPacket+4 || len(p.sbuf) > maxSFTPPacket+4 {
			t.Fatal("unbounded buffer")
		}
	})
}

func TestParseSCP(t *testing.T) {
	if i := parseSCP("scp -t /tmp/x"); i == nil || i.direction != "upload" || i.paths[0] != "/tmp/x" {
		t.Fatalf("%+v", i)
	}
	if i := parseSCP("/usr/bin/scp -r -f -- dir"); i == nil || i.direction != "download" || i.paths[0] != "dir" {
		t.Fatalf("%+v", i)
	}
	if parseSCP("ls -t") != nil || parseSCP("scp") != nil {
		t.Fatal("false positive")
	}
}

func TestAllowedEnv(t *testing.T) {
	for _, c := range []struct {
		n, v string
		ok   bool
	}{{"TERM", "xterm", true}, {"LANG", "C.UTF-8", true}, {"LC_ALL", "C", true}, {"LD_PRELOAD", "/x.so", false},
		{"PATH", "/bin", false}, {"LC_", "x", true}, {"lc_all", "x", false}, {"LANG", "a\nb", false}} {
		if AllowedEnv(c.n, c.v) != c.ok {
			t.Errorf("%s=%q", c.n, c.v)
		}
	}
}
