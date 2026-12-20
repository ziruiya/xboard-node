package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
)

// generatePairWithValidity returns a self-signed cert/key PEM pair whose
// validity window is expressed relative to the moment the test runs, so the
// fixtures can never rot into a fixed-date time bomb.
func generatePairWithValidity(t *testing.T, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// seedPersisted writes cert/key PEM into dir in the on-disk layout that
// loadPersistedPEM reads (cert.pem / key.pem under cert_dir).
func seedPersisted(t *testing.T, dir string, certPEM, keyPEM []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o644); err != nil {
		t.Fatalf("write cert.pem: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatalf("write key.pem: %v", err)
	}
}

func TestLoadPersistedPEM_ValidityWindow(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
		wantLoad  bool
	}{
		{"expired", now.Add(-48 * time.Hour), now.Add(-time.Hour), false},
		{"expiring_within_window", now.Add(-time.Hour), now.Add(7 * 24 * time.Hour), false},
		{"just_inside_window", now.Add(-time.Hour), now.Add(persistedCertRenewalWindow - time.Hour), false},
		{"healthy", now.Add(-time.Hour), now.Add(90 * 24 * time.Hour), true},
		{"just_outside_window", now.Add(-time.Hour), now.Add(persistedCertRenewalWindow + 24*time.Hour), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPEM, keyPEM := generatePairWithValidity(t, tc.notBefore, tc.notAfter)
			seedPersisted(t, dir, certPEM, keyPEM)

			m := NewManager(config.CertConfig{CertDir: dir})
			if got := m.loadPersistedPEM(); got != tc.wantLoad {
				t.Fatalf("loadPersistedPEM() = %v, want %v", got, tc.wantLoad)
			}
			if m.HasCert() != tc.wantLoad {
				t.Fatalf("HasCert() = %v, want %v", m.HasCert(), tc.wantLoad)
			}
			if tc.wantLoad {
				got := m.TLSCert()
				if string(got.CertPEM) != string(certPEM) || string(got.KeyPEM) != string(keyPEM) {
					t.Fatal("loaded material does not match persisted PEM")
				}
			}
		})
	}
}

func TestLoadPersistedPEM_CorruptPEM(t *testing.T) {
	dir := t.TempDir()
	_, keyPEM := generatePairWithValidity(t, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	seedPersisted(t, dir, []byte("this is not a PEM file at all"), keyPEM)

	m := NewManager(config.CertConfig{CertDir: dir})
	if m.loadPersistedPEM() {
		t.Fatal("loadPersistedPEM() = true for corrupt cert PEM, want false")
	}
	if m.HasCert() {
		t.Fatal("HasCert() = true after corrupt load, want false")
	}
}

// TestValidatePersistedCertLifetime_ParseFailure covers the fail-safe branch
// directly: bytes that cannot be parsed as an x509 certificate must be
// rejected rather than loaded.
func TestValidatePersistedCertLifetime_ParseFailure(t *testing.T) {
	bogus := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a DER certificate")})
	if err := validatePersistedCertLifetime(bogus, time.Now()); err == nil {
		t.Fatal("validatePersistedCertLifetime(bogus DER) = nil, want error")
	}
	if err := validatePersistedCertLifetime([]byte("no pem block"), time.Now()); err == nil {
		t.Fatal("validatePersistedCertLifetime(no PEM block) = nil, want error")
	}
}

// TestStartSelfSigned_RegeneratesExpiredPersisted proves the end-to-end
// behaviour the lifetime check exists for: an expired persisted cert is not
// reused, startSelfSigned generates a fresh one, and the fresh material is
// what ends up persisted on disk for the next restart.
func TestStartSelfSigned_RegeneratesExpiredPersisted(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	expiredCert, expiredKey := generatePairWithValidity(t, now.Add(-48*time.Hour), now.Add(-time.Hour))
	seedPersisted(t, dir, expiredCert, expiredKey)

	m := NewManager(config.CertConfig{CertDir: dir, CertMode: "self", Domain: "example.test"})
	if err := m.startSelfSigned(); err != nil {
		t.Fatalf("startSelfSigned: %v", err)
	}
	if !m.HasCert() {
		t.Fatal("expected a certificate after startSelfSigned")
	}
	got := m.TLSCert()
	if string(got.CertPEM) == string(expiredCert) {
		t.Fatal("expired persisted certificate was reused instead of regenerated")
	}
	if err := validatePersistedCertLifetime(got.CertPEM, time.Now()); err != nil {
		t.Fatalf("regenerated cert should be well outside the renewal window: %v", err)
	}
	// The regenerated material must have replaced the expired files via the
	// existing storePEM -> persistPEM path.
	onDisk, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		t.Fatalf("read persisted cert: %v", err)
	}
	if string(onDisk) != string(got.CertPEM) {
		t.Fatal("persisted cert.pem was not replaced with the regenerated certificate")
	}
}
