package sshd

import (
	"encoding/binary"
	"io"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
)

// sftpPacket builds an SFTP packet from a type and its fields (uint32 or string).
func sftpPacket(typ byte, fields ...any) []byte {
	b := []byte{typ}
	for _, f := range fields {
		switch v := f.(type) {
		case uint32:
			b = binary.BigEndian.AppendUint32(b, v)
		case string:
			b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
			b = append(b, v...)
		}
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func readSFTPPacket(t *testing.T, r io.Reader) []byte {
	t.Helper()
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		t.Fatalf("read sftp packet: %v", err)
	}
	b := make([]byte, binary.BigEndian.Uint32(n[:]))
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatalf("read sftp packet: %v", err)
	}
	return b
}

// Unknown extended requests are answered by Ferret; reusing a pending request id ends the session
// (review M1).
func TestSFTPRawProtocol(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	in.Write(sftpPacket(1, uint32(3)))
	if v := readSFTPPacket(t, out); v[0] != 2 {
		t.Fatalf("no VERSION: %x", v)
	}
	in.Write(sftpPacket(200, uint32(1), "copy-file", "/etc/passwd", "/tmp/x", uint32(0)))
	st := readSFTPPacket(t, out)
	if st[0] != 101 || binary.BigEndian.Uint32(st[1:]) != 1 || binary.BigEndian.Uint32(st[5:]) != 8 {
		t.Fatalf("expected OP_UNSUPPORTED for request 1: %x", st)
	}
	// two OPENs with the same id in one write: the second one is a protocol violation
	in.Write(append(sftpPacket(3, uint32(7), "/etc/hostname", uint32(1), uint32(0)),
		sftpPacket(3, uint32(7), "/tmp/harmless", uint32(1), uint32(0))...))
	term := e.waitEvent(audit.TSessionTerminated)
	if term.Data["reason"] != "SFTP protocol violation" {
		t.Fatalf("%+v", term)
	}
	var refused, violation bool
	for _, ev := range e.events(audit.TSFTPOp) {
		switch ev.Data["op"] {
		case "extended":
			refused = ev.Data["name"] == "copy-file" && ev.Outcome == audit.OutcomeDenied
		case "protocol_violation":
			violation = ev.Outcome == audit.OutcomeDenied
		case "open", "read":
			t.Errorf("open after the violation was audited: %+v", ev)
		}
	}
	if !refused || !violation {
		t.Fatalf("refused=%v violation=%v\n%s", refused, violation, e.dumpEvents())
	}
}
