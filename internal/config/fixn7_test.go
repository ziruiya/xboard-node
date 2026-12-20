package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// F-N-03-27 regression: a node without its own cert block must get a
// cert dir derived from its own kernel dir, not the parent default.
func TestExpandNodesDerivesPerNodeCertDir(t *testing.T) {
	base := &Config{}
	base.Kernel.ConfigDir = "/srv/node"
	base.Cert.CertDir = filepath.Join("/srv/node", "certs")
	base.Nodes = []NodeEntry{{NodeID: 5}}
	nodes := base.ExpandNodes()
	if len(nodes) != 1 {
		t.Fatalf("nodes = %d", len(nodes))
	}
	want := filepath.Join("/srv/node/node-5", "certs")
	if nodes[0].Cert.CertDir != want {
		t.Fatalf("CertDir = %q, want %q", nodes[0].Cert.CertDir, want)
	}
}

// F-N-03-34/35/36 regression: layout validation must catch expanded
// nodes sharing a kernel dir (even via different spellings) and
// instances sharing a cert dir.
func TestValidateStartupLayoutExpandedAndCertDirs(t *testing.T) {
	mk := func(id string, nodes []NodeEntry) *Config {
		c := &Config{InstanceID: id}
		c.Panel.URL = "https://panel.example.com"
		c.Kernel.ConfigDir = "/srv/shared"
		c.Nodes = nodes
		return c
	}
	// Two instances whose expanded nodes share a kernel config dir.
	a := mk("a", []NodeEntry{{NodeID: 1}})
	b := mk("b", []NodeEntry{{NodeID: 2}})
	b.Kernel.ConfigDir = "/srv/./shared"
	if err := ValidateStartupLayout([]*Config{a, b}); err == nil || !strings.Contains(err.Error(), "config_dir") {
		t.Fatalf("expected config_dir conflict, got %v", err)
	}
	// Distinct kernel dirs but a shared cert dir.
	c1 := mk("c1", nil)
	c1.Kernel.ConfigDir = "/srv/one"
	c1.Cert.CertDir = "/srv/certs"
	c2 := mk("c2", nil)
	c2.Kernel.ConfigDir = "/srv/two"
	c2.Cert.CertDir = "/srv/certs"
	c2.Panel.NodeID = 9
	if err := ValidateStartupLayout([]*Config{c1, c2}); err == nil || !strings.Contains(err.Error(), "cert_dir") {
		t.Fatalf("expected cert_dir conflict, got %v", err)
	}
}
