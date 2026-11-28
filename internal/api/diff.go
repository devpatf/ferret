package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
)

// secretKey reports whether a JSON field holds a secret.
func secretKey(k string) bool {
	k = strings.ToLower(k)
	switch k {
	case "secret", "password", "token", "client_secret", "private_key", "passphrase", "secret_access_key", "access_key_secret":
		return true
	}
	return strings.HasSuffix(k, "_enc") || strings.HasSuffix(k, "_secret") || strings.HasSuffix(k, "_password") || strings.HasSuffix(k, "_token")
}

// RedactedMarker renders the placeholder for a secret value (hash of its JSON form, truncated).
func RedactedMarker(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return "<redacted:sha256:" + hex.EncodeToString(h[:])[:12] + ">"
}

// toJSONValue converts v into plain JSON values (maps, slices, scalars).
func toJSONValue(v any) any {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

// Redact replaces secret fields (recursively) by RedactedMarker.
func Redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if secretKey(k) && val != nil && val != "" {
				out[k] = RedactedMarker(val)
			} else {
				out[k] = Redact(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = Redact(x[i])
		}
		return out
	}
	return v
}

// Diff returns {"before": …, "after": …} with only the changed top-level fields of two objects,
// secrets redacted. before or after may be nil (create / delete).
func Diff(before, after any) map[string]any {
	b, a := Redact(toJSONValue(before)), Redact(toJSONValue(after))
	bm, bok := b.(map[string]any)
	am, aok := a.(map[string]any)
	if !bok || !aok {
		return map[string]any{"before": b, "after": a}
	}
	ob, oa := map[string]any{}, map[string]any{}
	for k, v := range bm {
		if k == "updated_at" {
			continue
		}
		if !reflect.DeepEqual(v, am[k]) {
			ob[k] = v
			oa[k] = am[k]
		}
	}
	for k, v := range am {
		if _, seen := bm[k]; !seen && k != "updated_at" {
			ob[k] = nil
			oa[k] = v
		}
	}
	return map[string]any{"before": ob, "after": oa}
}
