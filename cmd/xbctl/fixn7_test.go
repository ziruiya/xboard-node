package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

// F-N-01-46/47/48/51/52 regression: writeRootConfig must round-trip the
// fields the old file structs dropped (direct tokens, standalone, log3,
// top-level health_port, shared kernel custom fields).
func TestWriteRootConfigPreservesFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	root := &config.RootConfig{}
	root.Config.HealthPort = 65530
	root.Config.Log3 = config.Log3Config{DataDir: "/var/log3"}
	root.Config.Kernel = config.KernelConfig{Type: "singbox", LogLevel: "warn", ConfigDir: "/etc/xboard-node", GeoDataDir: "/geo", CustomConfig: "/custom.json"}
	inst := config.Config{
		InstanceID: "inst-1",
		HealthPort: 65531,
	}
	inst.Panel.URL = "https://panel.example.com"
	inst.Panel.Token = "direct-token"
	inst.Panel.TokenEnv = "INST_TOKEN"
	inst.Panel.NodeID = 7
	inst.Kernel = config.KernelConfig{Type: "singbox", ConfigDir: "/etc/xboard-node/instances/inst-1"}
	inst.Standalone = &config.StandaloneConfig{Enabled: true}
	root.Instances = []config.Config{inst}
	if err := writeRootConfig(path, root); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.HealthPort != 65530 {
		t.Fatalf("top-level health_port lost: %d", loaded.HealthPort)
	}
	if loaded.Log3.DataDir != "/var/log3" {
		t.Fatalf("top-level log3 lost: %+v", loaded.Log3)
	}
	if loaded.Kernel.GeoDataDir != "/geo" || loaded.Kernel.CustomConfig != "/custom.json" {
		t.Fatalf("shared kernel fields lost: %+v", loaded.Kernel)
	}
	got := loaded.Instances[0]
	if got.Panel.Token != "direct-token" {
		t.Fatalf("direct panel token lost on rewrite")
	}
	if got.Standalone == nil || !got.Standalone.Enabled {
		t.Fatalf("standalone lost on rewrite: %+v", got.Standalone)
	}
}

// F-N-01-56 regression: pruning a removed instance must not delete a
// credential key still referenced by a kept instance.
func TestPruneCredentialKeysKeepsSharedKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.env")
	if err := os.WriteFile(path, []byte("SHARED_KEY=aaa\nOTHER_KEY=bbb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed := config.Config{}
	removed.Panel.TokenEnv = "SHARED_KEY"
	keptInst := config.Config{}
	keptInst.Panel.TokenEnv = "SHARED_KEY"
	other := config.Config{}
	other.Panel.TokenEnv = "OTHER_KEY"
	if err := pruneCredentialKeys(path, []config.Config{removed, other}, []config.Config{keptInst}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "SHARED_KEY=aaa") {
		t.Fatalf("shared key was pruned: %q", data)
	}
	if strings.Contains(string(data), "OTHER_KEY") {
		t.Fatalf("unshared removed key should be pruned: %q", data)
	}
}

// F-N-01-77 regression: replacing an instance keeps stored fields the
// new flags did not mention.
func TestPreserveInstanceFields(t *testing.T) {
	prev := config.Config{}
	prev.Cert.Domain = "node.example.com"
	prev.Nodes = []config.NodeEntry{{NodeID: 3}}
	prev.Standalone = &config.StandaloneConfig{Enabled: true}
	next := config.Config{}
	preserveInstanceFields(&next, prev)
	if next.Cert.Domain != "node.example.com" || len(next.Nodes) != 1 || next.Standalone == nil {
		t.Fatalf("fields not preserved: %+v", next)
	}
}
