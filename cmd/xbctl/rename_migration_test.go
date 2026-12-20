package main

import (
	"os"
	"path/filepath"
	"testing"
)

// FP-N-27 migration: a legacy-only install tree is renamed wholesale.
func TestMigrateLegacyInstallFilesRename(t *testing.T) {
	base := t.TempDir()
	legacyRoot := filepath.Join(base, "xboard-node")
	newRoot := filepath.Join(base, "snode")
	if err := os.MkdirAll(filepath.Join(legacyRoot, "instances", "i1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyRoot, "config.yml"), []byte("cfg"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyRoot, "install-meta.json"), []byte(`{"version":"v1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	legacyBin := filepath.Join(base, "xboard-node-bin")
	legacyUnit := filepath.Join(base, "xboard-node.service")
	_ = os.WriteFile(legacyBin, []byte("bin"), 0o755)
	_ = os.WriteFile(legacyUnit, []byte("unit"), 0o644)
	if err := migrateLegacyInstallFilesAt(legacyRoot, newRoot, []string{legacyBin}, legacyUnit,
		filepath.Join(base, "snode.service"), filepath.Join(base, "snode"), filepath.Join(base, "sctl")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(newRoot, "config.yml")); err != nil {
		t.Fatalf("config not migrated: %v", err)
	}
	if _, err := os.Stat(legacyRoot); !os.IsNotExist(err) {
		t.Fatalf("legacy root still exists: %v", err)
	}
	if _, err := os.Stat(legacyBin); !os.IsNotExist(err) {
		t.Fatalf("legacy binary still exists: %v", err)
	}
	if _, err := os.Stat(legacyUnit); !os.IsNotExist(err) {
		t.Fatalf("legacy unit still exists: %v", err)
	}
}

// FP-N-27 migration merge: existing new-layout files win, missing
// legacy files are moved over, legacy tree is dropped.
func TestMigrateLegacyInstallFilesMergeKeepsNew(t *testing.T) {
	base := t.TempDir()
	legacyRoot := filepath.Join(base, "xboard-node")
	newRoot := filepath.Join(base, "snode")
	_ = os.MkdirAll(legacyRoot, 0o755)
	_ = os.MkdirAll(newRoot, 0o755)
	_ = os.WriteFile(filepath.Join(legacyRoot, "config.yml"), []byte("old"), 0o600)
	_ = os.WriteFile(filepath.Join(newRoot, "config.yml"), []byte("new"), 0o600)
	_ = os.WriteFile(filepath.Join(legacyRoot, "credentials.env"), []byte("creds"), 0o600)
	if err := migrateLegacyInstallFilesAt(legacyRoot, newRoot, nil, "", "",
		filepath.Join(base, "snode"), filepath.Join(base, "sctl")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(newRoot, "config.yml"))
	if string(got) != "new" {
		t.Fatalf("new config overwritten: %q", got)
	}
	if _, err := os.Stat(filepath.Join(newRoot, "credentials.env")); err != nil {
		t.Fatalf("legacy credentials not merged: %v", err)
	}
	if _, err := os.Stat(legacyRoot); !os.IsNotExist(err) {
		t.Fatalf("legacy root still exists: %v", err)
	}
}

// FP-N-08/09: SNODE_DOWNLOAD_BASE overrides the built-in base and
// SHA256SUMS derives from the same effective base.
func TestEffectiveDownloadBaseEnvOverride(t *testing.T) {
	t.Setenv("SNODE_DOWNLOAD_BASE", "https://mirror.example.com/releases/")
	if got := checksumsURL("latest"); got != "https://mirror.example.com/releases/latest/download/SHA256SUMS" {
		t.Fatalf("checksumsURL = %s", got)
	}
	if got := resolveDownloadURL("snode-linux-amd64", "v1.2.3"); got != "https://mirror.example.com/releases/download/v1.2.3/snode-linux-amd64" {
		t.Fatalf("resolveDownloadURL = %s", got)
	}
}

// P1 regression guard: the production legacy constants must point at
// the OLD xbctl layout, never at the new sctl paths. The migration
// tests above use self-made temp paths and cannot catch a wrong
// constant table; this test exercises the production values directly.
func TestLegacyConstantsPointAtOldLayout(t *testing.T) {
	if legacyCLIPath != "/usr/local/bin/xbctl" {
		t.Fatalf("legacyCLIPath = %q, want /usr/local/bin/xbctl", legacyCLIPath)
	}
	if legacyCLISymlink != "/usr/bin/xbctl" {
		t.Fatalf("legacyCLISymlink = %q, want /usr/bin/xbctl", legacyCLISymlink)
	}
	if legacyBinaryPath != "/usr/local/bin/xboard-node" {
		t.Fatalf("legacyBinaryPath = %q, want /usr/local/bin/xboard-node", legacyBinaryPath)
	}
	if legacyInstallRoot != "/etc/xboard-node" {
		t.Fatalf("legacyInstallRoot = %q, want /etc/xboard-node", legacyInstallRoot)
	}
	if legacyMetaPath != "/etc/xboard-node/install-meta.json" {
		t.Fatalf("legacyMetaPath = %q, want /etc/xboard-node/install-meta.json", legacyMetaPath)
	}
	if legacyServiceName != "xboard-node.service" || legacyServiceFilePath != "/etc/systemd/system/xboard-node.service" {
		t.Fatalf("legacy service = %q / %q", legacyServiceName, legacyServiceFilePath)
	}
	// Legacy values must never alias the new layout (that aliasing is
	// what made migration delete the new /usr/bin/sctl symlink).
	if legacyCLIPath == defaultCLIPath || legacyCLISymlink == defaultCLISymlink || legacyBinaryPath == defaultBinaryPath {
		t.Fatalf("legacy constants alias new layout: cli=%q symlink=%q bin=%q", legacyCLIPath, legacyCLISymlink, legacyBinaryPath)
	}
	if defaultCLIPath != "/usr/local/bin/sctl" || defaultCLISymlink != "/usr/bin/sctl" || defaultBinaryPath != "/usr/local/bin/snode" {
		t.Fatalf("default constants = %q %q %q", defaultCLIPath, defaultCLISymlink, defaultBinaryPath)
	}
}
