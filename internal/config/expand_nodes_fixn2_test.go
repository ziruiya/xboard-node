package config

import (
	"path/filepath"
	"testing"
)

// F-N-03-26: a non-nil KernelOverride that omits ConfigDir must still
// receive an isolated per-node kernel directory; nodes must not share
// the global ConfigDir.
func TestExpandNodesKernelOverrideWithoutConfigDirIsolates(t *testing.T) {
	base := &Config{}
	base.Kernel.Type = "singbox"
	base.Kernel.ConfigDir = "/var/lib/xn"
	base.Kernel.GeoDataDir = "/var/lib/xn"
	base.Nodes = []NodeEntry{
		{NodeID: 1, Kernel: &KernelOverride{LogLevel: "debug"}},
		{NodeID: 2, Kernel: &KernelOverride{LogLevel: "info"}},
		{NodeID: 3},
		{NodeID: 4, Kernel: &KernelOverride{ConfigDir: "/custom/dir"}},
	}

	nodes := base.ExpandNodes()
	if len(nodes) != 4 {
		t.Fatalf("expected 4 expanded nodes, got %d", len(nodes))
	}
	wantDirs := map[int]string{
		1: filepath.Join("/var/lib/xn", "node-1"),
		2: filepath.Join("/var/lib/xn", "node-2"),
		3: filepath.Join("/var/lib/xn", "node-3"),
		4: "/custom/dir",
	}
	seen := map[string]int{}
	for _, n := range nodes {
		want, ok := wantDirs[n.Panel.NodeID]
		if !ok {
			t.Fatalf("unexpected node id %d", n.Panel.NodeID)
		}
		if n.Kernel.ConfigDir != want {
			t.Errorf("node %d ConfigDir = %q, want %q", n.Panel.NodeID, n.Kernel.ConfigDir, want)
		}
		if prev, dup := seen[n.Kernel.ConfigDir]; dup {
			t.Errorf("nodes %d and %d share ConfigDir %q", prev, n.Panel.NodeID, n.Kernel.ConfigDir)
		}
		seen[n.Kernel.ConfigDir] = n.Panel.NodeID
	}
	if nodes[0].Kernel.LogLevel != "debug" {
		t.Errorf("node 1 override LogLevel lost, got %q", nodes[0].Kernel.LogLevel)
	}
	// Cert dir must follow the isolated kernel dir, not the shared base.
	if want := filepath.Join("/var/lib/xn", "node-1", "certs"); nodes[0].Cert.CertDir != "" && nodes[0].Cert.CertDir != want {
		t.Errorf("node 1 CertDir = %q, want %q", nodes[0].Cert.CertDir, want)
	}
}
