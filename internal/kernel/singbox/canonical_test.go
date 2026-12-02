package singbox

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestCanonicalGeneratedHashIgnoresUserOrder(t *testing.T) {
	spec := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	usersAB := []model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 2, UUID: "uuid-b"}}
	usersBA := []model.UserSpec{{ID: 2, UUID: "uuid-b"}, {ID: 1, UUID: "uuid-a"}}
	h1, ok1 := canonicalGeneratedHash(buildConfig(config.KernelConfig{}, spec, usersAB, kernel.TLSCert{}, true))
	h2, ok2 := canonicalGeneratedHash(buildConfig(config.KernelConfig{}, spec, usersBA, kernel.TLSCert{}, true))
	if !ok1 || !ok2 {
		t.Fatal("hash unexpectedly unavailable for a generated config")
	}
	if h1 == "" || h1 != h2 {
		t.Fatalf("user order changed the generated-config hash: %q vs %q", h1, h2)
	}
}

func TestCanonicalGeneratedHashDetectsRealChanges(t *testing.T) {
	spec := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	base, baseOK := canonicalGeneratedHash(buildConfig(config.KernelConfig{}, spec, users, kernel.TLSCert{}, true))
	if !baseOK {
		t.Fatal("hash unexpectedly unavailable for a generated config")
	}

	otherPort := &model.NodeSpec{Protocol: "vless", ServerPort: 8443}
	if got, _ := canonicalGeneratedHash(buildConfig(config.KernelConfig{}, otherPort, users, kernel.TLSCert{}, true)); got == base {
		t.Fatal("port change did not change the generated-config hash")
	}
	otherUsers := []model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 2, UUID: "uuid-b"}}
	if got, _ := canonicalGeneratedHash(buildConfig(config.KernelConfig{}, spec, otherUsers, kernel.TLSCert{}, true)); got == base {
		t.Fatal("user set change did not change the generated-config hash")
	}
	// Deterministic: same inputs, same hash, every time.
	again, _ := canonicalGeneratedHash(buildConfig(config.KernelConfig{}, spec, users, kernel.TLSCert{}, true))
	if again != base {
		t.Fatalf("hash not deterministic: %q vs %q", again, base)
	}
}

func TestCanonicalGeneratedHashKeepsRuleOrderSemantic(t *testing.T) {
	rules := func(first, second string) map[string]any {
		return map[string]any{"route": map[string]any{"rules": []any{
			map[string]any{"domain": first, "outbound": "direct"},
			map[string]any{"domain": second, "outbound": "block"},
		}}}
	}
	h1, _ := canonicalGeneratedHash(rules("a.example", "b.example"))
	h2, _ := canonicalGeneratedHash(rules("b.example", "a.example"))
	if h1 == h2 {
		t.Fatal("rule order was canonicalized away; rule order is semantic and must change the hash")
	}
}

// TestCanonicalGeneratedHashUnavailableNeverComparesEqual is the
// LOG-1-R1 M-04 regression test: a config value encoding/json cannot
// marshal (here a func) fails both the canonical and the raw marshal.
// The result must report unavailable (ok=false) on EVERY call, so the
// caller-side rule "unavailable counts as changed" can never mistake
// two consecutive failures for an unchanged config.
func TestCanonicalGeneratedHashUnavailableNeverComparesEqual(t *testing.T) {
	bad := map[string]any{"inbounds": []any{map[string]any{"listen": func() {}}}}
	h1, ok1 := canonicalGeneratedHash(bad)
	h2, ok2 := canonicalGeneratedHash(bad)
	if ok1 || ok2 {
		t.Fatalf("unmarshalable config reported an available hash: %q, %q", h1, h2)
	}
	if h1 != "canonical-hash-unavailable" || h2 != "canonical-hash-unavailable" {
		t.Fatalf("unavailable sentinel changed: %q, %q", h1, h2)
	}
	// A normal config still hashes as available and differs.
	good, okGood := canonicalGeneratedHash(map[string]any{"inbounds": []any{}})
	if !okGood || good == h1 {
		t.Fatalf("normal config hash broken: %q ok=%v", good, okGood)
	}
}

// TestGenHashFingerprintSequenceUnavailableClears is the LOG-1-R1
// M-04-R1 regression test for the sequence A → (hash unavailable) → A:
// after config A is applied and fingerprinted, a different config B
// whose hash is unavailable is applied successfully. The fingerprint
// must be cleared at that point; when A is offered again, its hash
// must NOT compare equal to the recorded fingerprint (which would
// wrongly skip the reload while B is still running).
func TestGenHashFingerprintSequenceUnavailableClears(t *testing.T) {
	s := &SingBox{}
	spec := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	hashA, okA := canonicalGeneratedHash(buildConfig(config.KernelConfig{}, spec, users, kernel.TLSCert{}, true))
	if !okA {
		t.Fatal("hash unexpectedly unavailable for config A")
	}

	// Step 1: A applied successfully → fingerprint = hash(A). An
	// unchanged re-offer of A would (correctly) compare equal here.
	s.noteAppliedGenHash(hashA, true)
	if s.lastGenHash != hashA {
		t.Fatalf("fingerprint after applying A = %q, want hash(A)", s.lastGenHash)
	}

	// Step 2: B applied successfully with an unavailable hash → the
	// fingerprint is cleared, not left at hash(A).
	s.noteAppliedGenHash("canonical-hash-unavailable", false)
	if s.lastGenHash != "" {
		t.Fatalf("fingerprint after unavailable-hash apply = %q, want cleared", s.lastGenHash)
	}

	// Step 3: A offered again → its hash differs from the cleared
	// fingerprint, so the Reload decision cannot skip it.
	if hashA == s.lastGenHash {
		t.Fatal("returning to A would compare equal against a stale fingerprint and be wrongly skipped")
	}

	// A failed apply must not disturb a valid fingerprint: the
	// registration helper is only invoked on success paths, and a
	// successful re-apply of A restores the fingerprint.
	s.noteAppliedGenHash(hashA, true)
	if s.lastGenHash != hashA {
		t.Fatalf("fingerprint after re-applying A = %q, want hash(A)", s.lastGenHash)
	}
}
