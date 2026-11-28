package singbox

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
)

// canonicalGeneratedHash hashes the generated sing-box configuration
// after canonicalization. It answers "would the kernel actually run
// something different?" rather than "did any management-side field
// move?": fields of the node spec that do not reach the generated
// config for the node's protocol, and the ORDER of users inside an
// inbound (the panel may return the same set in any order), must not
// register as a config change, because treating them as one recreates
// inbounds and kills every UDP association they carry (N1-12).
//
// Canonicalization: JSON object keys are sorted by encoding/json
// itself; arrays keep their order (rule order is semantic) EXCEPT
// arrays whose every element is a credential object (carrying a "uuid"
// or "password" field) — user lists — which are sorted by their
// canonical JSON form.
//
// The second return value is false when no hash could be computed at
// all (LOG-1-R1 M-04): two consecutive failures would otherwise both
// yield the same fixed sentinel and compare EQUAL, disguising an
// uncomputable config as "unchanged". Callers must treat !ok as
// "changed" and must never record an unavailable hash as the applied
// fingerprint.
func canonicalGeneratedHash(cfgMap map[string]any) (string, bool) {
	data, err := json.Marshal(canonicalizeConfigValue(cfgMap))
	if err != nil {
		// Defensive (acceptance G-1): never return "" on failure. An
		// empty hash compares equal to a zero-value lastGenHash and
		// could mask a real change as a no-op (and callers slice the
		// hash for logging). Fall back to hashing the raw marshal of
		// the un-canonicalized map; if even that fails, report the
		// hash as unavailable (ok=false) with a fixed sentinel that
		// cannot collide with a real hex digest.
		raw, rawErr := json.Marshal(cfgMap)
		if rawErr != nil {
			return "canonical-hash-unavailable", false
		}
		sum := sha256.Sum256(raw)
		return fmt.Sprintf("%x", sum), true
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum), true
}

// noteAppliedGenHash records the generated-config fingerprint after a
// SUCCESSFUL application (Start swap or Reload). Callers must invoke
// it only once the new config is actually in effect; a failed apply
// must leave the previous fingerprint untouched.
//
// LOG-1-R1 M-04-R1: when the applied config's hash is unavailable, the
// fingerprint is cleared rather than left at the previous config's
// value. Keeping the old value would let a later return to that older
// config compare equal against the stale fingerprint and be skipped
// while a different config is running. The empty fingerprint can never
// produce a false "unchanged": a computable hash is a hex digest
// (never ""), and an unavailable one forces "changed" via the !ok rule
// in the Reload decision.
func (s *SingBox) noteAppliedGenHash(genHash string, genHashOK bool) {
	if genHashOK {
		s.lastGenHash = genHash
	} else {
		s.lastGenHash = ""
	}
}

// shortHash returns at most the first 8 characters of a hash for
// logging, tolerating short or empty values.
func shortHash(hash string) string {
	if len(hash) > 8 {
		return hash[:8]
	}
	return hash
}

// canonicalizeConfigValue first normalizes through a JSON round-trip
// (buildConfig nests typed slices such as []M that a plain type switch
// on []any would miss), then sorts credential lists recursively.
func canonicalizeConfigValue(v any) any {
	data, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var generic any
	if err := json.Unmarshal(data, &generic); err != nil {
		return v
	}
	return canonicalizeGeneric(generic)
}

func canonicalizeGeneric(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = canonicalizeGeneric(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = canonicalizeGeneric(val)
		}
		if isCredentialList(out) {
			sort.SliceStable(out, func(i, j int) bool {
				return configValueSortKey(out[i]) < configValueSortKey(out[j])
			})
		}
		return out
	default:
		return v
	}
}

// isCredentialList reports whether every element is an object carrying
// a "uuid" or "password" field, i.e. the array is a user/credential
// list whose element order carries no meaning.
func isCredentialList(items []any) bool {
	if len(items) == 0 {
		return false
	}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return false
		}
		_, hasUUID := m["uuid"]
		_, hasPassword := m["password"]
		if !hasUUID && !hasPassword {
			return false
		}
	}
	return true
}

func configValueSortKey(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(data)
}
