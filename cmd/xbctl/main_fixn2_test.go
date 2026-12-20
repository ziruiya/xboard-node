package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

// F-N-01-75: a corrupt existing config must produce an error, not an
// empty root config that later overwrites the file.
func TestLoadWritableRootConfigRejectsCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("instances: [unclosed\npanel: {url: "), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWritableRootConfig(path); err == nil {
		t.Fatal("expected error for corrupt config, got nil")
	}
}

// F-N-01-46: fields xbctl cannot preserve must be refused at load time
// instead of being silently dropped by the next rewrite.
func TestLoadWritableRootConfigRejectsUnpreservableFields(t *testing.T) {
	dir := t.TempDir()

	top := filepath.Join(dir, "top.yml")
	if err := os.WriteFile(top, []byte("panel:\n  url: \"https://a.example\"\nunknown_future_field: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWritableRootConfig(top); err == nil {
		t.Fatal("expected error for unknown top-level field, got nil")
	}

	inst := filepath.Join(dir, "inst.yml")
	content := "instances:\n  - panel:\n      url: \"https://a.example\"\n    kernel:\n      type: \"singbox\"\n      config_dir: \"/tmp/k\"\n    log:\n      level: \"info\"\n      output: \"stdout\"\n    mystery_field: true\n"
	if err := os.WriteFile(inst, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWritableRootConfig(inst); err == nil {
		t.Fatal("expected error for unknown instance field, got nil")
	}
}

// F-N-01-75: runConfigInit on a corrupt existing config must abort and
// leave the original file byte-for-byte intact.
func TestRunConfigInitCorruptExistingConfigNotOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	original := []byte("instances: [unclosed\npanel: {url: ")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	err := runConfigInit([]string{
		"--config", path,
		"--output", path,
		"--mode", "node",
		"--panel-url", "https://panel.example",
		"--node-id", "7",
		"--kernel", "singbox",
	})
	if err == nil {
		t.Fatal("expected runConfigInit to abort on corrupt existing config")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatalf("config file was modified despite load failure:\nbefore: %q\nafter:  %q", original, after)
	}
}

// F-N-01-75: a genuinely missing config file is a fresh install and
// must still succeed.
func TestRunConfigInitMissingFileCreatesConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := runConfigInit([]string{
		"--config", path,
		"--output", path,
		"--mode", "node",
		"--panel-url", "https://panel.example",
		"--node-id", "7",
		"--kernel", "singbox",
		"--token", "tok-new",
	}); err != nil {
		t.Fatalf("runConfigInit on missing file: %v", err)
	}
	root, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatalf("reload written config: %v", err)
	}
	instances := normalizeRootInstances(root)
	if len(instances) != 1 || instances[0].Panel.NodeID != 7 {
		t.Fatalf("expected exactly the new instance, got %+v", instances)
	}
}

// F-N-01-46: merging a new instance must preserve existing instances
// including fields the old file structs dropped (panel/machine tokens,
// log3, standalone, full cert/ws settings).
func TestRunConfigInitPreservesExistingInstancesAndFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	existing := `instances:
  - panel:
      url: "https://a.example"
      token: "tok-a"
      token_env: "ENV_A"
      node_id: 11
      node_type: "vless"
    kernel:
      type: "singbox"
      config_dir: "/tmp/k-a"
      log_level: "warn"
    log:
      level: "info"
      output: "stdout"
    log3:
      data_dir: "/var/log3-a"
    health_port: 65001
  - panel:
      url: "https://b.example"
    kernel:
      type: "singbox"
      config_dir: "/tmp/k-b"
      log_level: "warn"
    log:
      level: "info"
      output: "stdout"
    machine:
      machine_id: 3
      token: "tok-m"
      token_env: "ENV_M"
log3:
  data_dir: "/var/log3-top"
`
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runConfigInit([]string{
		"--config", path,
		"--output", path,
		"--mode", "node",
		"--panel-url", "https://panel.example",
		"--node-id", "7",
		"--kernel", "singbox",
		"--token", "tok-new",
	}); err != nil {
		t.Fatalf("runConfigInit: %v", err)
	}
	root, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatalf("reload merged config: %v", err)
	}
	instances := normalizeRootInstances(root)
	if len(instances) != 3 {
		t.Fatalf("expected 3 instances after merge, got %d", len(instances))
	}
	var sawA, sawMachine, sawNew bool
	for _, inst := range instances {
		switch {
		case inst.Panel.URL == "https://a.example":
			sawA = true
			if inst.Panel.Token != "tok-a" {
				t.Errorf("instance A panel token lost, got %q", inst.Panel.Token)
			}
			if inst.Log3.DataDir != "/var/log3-a" {
				t.Errorf("instance A log3.data_dir lost, got %q", inst.Log3.DataDir)
			}
			if inst.HealthPort != 65001 {
				t.Errorf("instance A health_port lost, got %d", inst.HealthPort)
			}
		case inst.IsMachineMode():
			sawMachine = true
			if inst.Machine.Token != "tok-m" {
				t.Errorf("machine token lost, got %q", inst.Machine.Token)
			}
		case inst.Panel.NodeID == 7:
			sawNew = true
		}
	}
	if !sawA || !sawMachine || !sawNew {
		t.Errorf("merge lost instances: sawA=%v sawMachine=%v sawNew=%v", sawA, sawMachine, sawNew)
	}
	if root.Config.Log3.DataDir != "/var/log3-top" {
		t.Errorf("top-level log3.data_dir lost, got %q", root.Config.Log3.DataDir)
	}
}

// F-N-01-43: after the last binding is removed (Instances=nil and the
// embedded legacy Config cleared, as removeBinding now does), writing
// the root config must not resurrect the removed binding through the
// legacy single-instance fallback.
func TestWriteRootConfigClearedLegacyDoesNotResurrect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	root := &config.RootConfig{}
	root.Config.Panel.URL = "https://a.example"
	root.Config.Panel.NodeID = 11

	// Simulate removeBinding's last-binding path.
	root.Instances = nil
	root.Config = config.Config{}

	if err := writeRootConfig(path, root); err != nil {
		t.Fatalf("writeRootConfig: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "a.example") {
		t.Fatalf("removed binding resurrected in written config:\n%s", data)
	}
	loaded, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := normalizeRootInstances(loaded); len(got) != 0 {
		t.Fatalf("expected zero instances after last unbind, got %d", len(got))
	}
}

// F-N-01-46/75: rewriting an existing config keeps a .bak snapshot of
// the previous content and the new file stays parseable.
func TestWriteRootConfigKeepsBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	root := &config.RootConfig{}
	inst := config.Config{InstanceID: "one"}
	inst.Panel.URL = "https://a.example"
	inst.Panel.NodeID = 11
	root.Instances = []config.Config{inst}
	if err := writeRootConfig(path, root); err != nil {
		t.Fatalf("first write: %v", err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	root.Instances[0].Panel.NodeID = 12
	if err := writeRootConfig(path, root); err != nil {
		t.Fatalf("second write: %v", err)
	}
	bak, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(bak) != string(first) {
		t.Fatalf("backup does not match previous config:\nbak:   %q\nfirst: %q", bak, first)
	}
	loaded, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatalf("reload after rewrite: %v", err)
	}
	if got := normalizeRootInstances(loaded); len(got) != 1 || got[0].Panel.NodeID != 12 {
		t.Fatalf("rewritten config wrong: %+v", got)
	}
}
