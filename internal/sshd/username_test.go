package sshd

import (
	"strings"
	"testing"

	"github.com/devpatf/ferret/internal/policy"
)

func TestParseUsername(t *testing.T) {
	cases := []struct {
		in       string
		login    string
		target   string
		explicit bool
		err      bool
	}{
		{"", "", "", false, false},
		{"db01", "", "db01", false, false},
		{"root@db01", "root", "db01", true, false},
		{"root@DB01", "root", "db01", true, false},
		{"root@db01.ferret", "root", "db01", true, false},
		{"postgres@db01.prod.example", "postgres", "db01.prod.example", true, false},
		{"alice", "", "alice", false, false},
		{"root@", "", "", false, true},
		{"@db01", "", "", false, true},
		{"root@db01@ferret.example.com", "", "", false, true},
		{"root@db01:22", "", "", false, true},
		{"-oProxyCommand@db01", "", "", false, true},
		{"root@-db01", "", "", false, true},
		{"root@db01.", "", "", false, true},
		{"root@db..01", "", "", false, true},
		{"ro ot@db01", "", "", false, true},
		{"root@db01\n", "", "", false, true},
		{"ticket:abc@db01", "", "", false, true},
		{"root@" + strings.Repeat("a", 64), "", "", false, true},
		{"DOMAIN\\user", "", "", false, true},
	}
	for _, c := range cases {
		u, err := ParseUsername(c.in, ".ferret")
		if c.err {
			if err == nil {
				t.Errorf("%q: expected error, got %+v", c.in, u)
			}
			continue
		}
		if err != nil || u.Login != c.login || u.Target != c.target || u.Explicit != c.explicit {
			t.Errorf("%q: got %+v, %v", c.in, u, err)
		}
	}
}

func FuzzParseUsername(f *testing.F) {
	for _, s := range []string{"", "db01", "root@db01", "a@b@c", "root@db01.ferret", "x@-y", "ü@db01", "root@db01.prod"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := ParseUsername(s, ".ferret")
		if err != nil {
			return
		}
		if u.Login != "" && !policy.ValidLogin(u.Login) {
			t.Fatalf("invalid login accepted: %q", u.Login)
		}
		if s != "" && !ValidTargetName(u.Target) {
			t.Fatalf("invalid target accepted: %q", u.Target)
		}
		if strings.Count(s, "@") > 1 || strings.ContainsAny(u.Target, "@:/ \\\x00\n") {
			t.Fatalf("bad input accepted: %q -> %+v", s, u)
		}
		if u.Explicit != strings.Contains(s, "@") {
			t.Fatalf("explicit flag wrong for %q", s)
		}
		// round trip
		again := u.Target
		if u.Explicit {
			again = u.Login + "@" + u.Target
		}
		if v, err := ParseUsername(again, ".ferret"); err != nil || v != u {
			t.Fatalf("round trip %q -> %+v -> %+v %v", s, u, v, err)
		}
	})
}

func TestProxyV2(t *testing.T) {
	hdr := append([]byte{}, proxyV2Sig...)
	hdr = append(hdr, 0x21, 0x11, 0, 12)
	body := []byte{203, 0, 113, 9, 192, 0, 2, 1, 0x30, 0x39, 0x08, 0xae}
	addr, err := parseProxyV2(hdr, func(n int) ([]byte, error) { return body[:n], nil })
	if err != nil || addr.String() != "203.0.113.9:12345" {
		t.Fatalf("%v %v", addr, err)
	}
	local := append(append([]byte{}, proxyV2Sig...), 0x20, 0x00, 0, 0)
	if a, err := parseProxyV2(local, func(n int) ([]byte, error) { return nil, nil }); err != nil || a != nil {
		t.Fatalf("LOCAL: %v %v", a, err)
	}
	bad := append(append([]byte{}, proxyV2Sig...), 0x11, 0x11, 0, 12)
	if _, err := parseProxyV2(bad, func(n int) ([]byte, error) { return body, nil }); err == nil {
		t.Fatal("version 1 accepted")
	}
	huge := append(append([]byte{}, proxyV2Sig...), 0x21, 0x11, 0xff, 0xff)
	if _, err := parseProxyV2(huge, func(n int) ([]byte, error) { return make([]byte, n), nil }); err == nil {
		t.Fatal("oversized header accepted")
	}
	short := append(append([]byte{}, proxyV2Sig...), 0x21, 0x11, 0, 4)
	if _, err := parseProxyV2(short, func(n int) ([]byte, error) { return body[:n], nil }); err == nil {
		t.Fatal("short address block accepted")
	}
}
