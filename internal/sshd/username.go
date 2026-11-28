package sshd

import (
	"errors"
	"strings"

	"github.com/devpatf/ferret/internal/policy"
)

// Username is the parsed SSH user name: grammar "[<login>@]<target>" (spec §3.1).
type Username struct {
	Login  string // empty = default login of the policy
	Target string // lowercase; empty = no target (picker / pure ProxyJump)
	// Explicit is true if the name contained "@", i.e. the user clearly meant a target.
	Explicit bool
}

var errUsername = errors.New("invalid user name; use [<login>@]<target>")

// ParseUsername parses and validates an SSH user name. Anything that is not exactly
// "[login@]target" is rejected. A trailing jump suffix on the target is removed.
func ParseUsername(s, jumpSuffix string) (Username, error) {
	if s == "" {
		return Username{}, nil
	}
	if len(s) > 64+1+253 {
		return Username{}, errUsername
	}
	var u Username
	target := s
	if i := strings.IndexByte(s, '@'); i >= 0 {
		u.Explicit = true
		u.Login, target = s[:i], s[i+1:]
		if !policy.ValidLogin(u.Login) {
			return Username{}, errUsername
		}
	}
	target = strings.ToLower(target)
	if jumpSuffix != "" && strings.HasSuffix(target, strings.ToLower(jumpSuffix)) && len(target) > len(jumpSuffix) {
		target = strings.TrimSuffix(target, strings.ToLower(jumpSuffix))
	}
	if !ValidTargetName(target) {
		return Username{}, errUsername
	}
	u.Target = target
	return u, nil
}

// ValidTargetName accepts DNS-like names: labels of [a-z0-9_-] separated by single dots, no
// leading/trailing dot or hyphen, at most 253 characters.
func ValidTargetName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}
