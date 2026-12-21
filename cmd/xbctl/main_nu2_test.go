package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

// NU-2 regression suite: xbctl config-rewrite integrity batch
// (F-N-01-5..87 cluster family + registered items ②③).

func TestNU2ParsePositiveIntStrict(t *testing.T) {
	if v, err := parsePositiveInt("12", "node-id"); err != nil || v != 12 {
		t.Fatalf("plain value: got %d, %v", v, err)
	}
	for _, bad := range []string{"12abc", "abc", "0", "-3", "", "1.5"} {
		if _, err := parsePositiveInt(bad, "node-id"); err == nil {
			t.Errorf("value %q accepted, want error", bad)
		}
	}
}

func TestNU2NormalizePanelURLForMatch(t *testing.T) {
	a := normalizePanelURLForMatch("https://Panel.Example.com/")
	b := normalizePanelURLForMatch("https://panel.example.com")
	if a != b {
		t.Fatalf("trailing slash / host case should match: %q vs %q", a, b)
	}
	if normalizePanelURLForMatch("https://panel.example.com") == normalizePanelURLForMatch("https://other.example.com") {
		t.Fatal("different hosts must not match")
	}
}

func TestNU2ValidReleaseVersion(t *testing.T) {
	for _, ok := range []string{"latest", "v1.2.3", "1.2.3", "v1.2.3-rc.1", "v10.20.30"} {
		if !validReleaseVersion(ok) {
			t.Errorf("%q rejected, want accepted", ok)
		}
	}
	for _, bad := range []string{"", "../etc", "v1.2", "a/b", "v1.2.3/../../x", "latest/x"} {
		if validReleaseVersion(bad) {
			t.Errorf("%q accepted, want rejected", bad)
		}
	}
}

func TestNU2ParseVersionOutput(t *testing.T) {
	if got := parseVersionOutput("snode v1.5.26 (built 2026-12-20)\n"); got != "v1.5.26" {
		t.Fatalf("got %q", got)
	}
	if got := parseVersionOutput(""); got != "" {
		t.Fatalf("empty output: got %q", got)
	}
	if !sameVersion("v1.2.3", "1.2.3") || sameVersion("v1.2.3", "v1.2.4") {
		t.Fatal("sameVersion semantics broken")
	}
}

func TestNU2EnvLineKey(t *testing.T) {
	cases := map[string]string{
		"KEY=value":        "KEY",
		"export KEY=value": "KEY",
		"  KEY = value":    "KEY",
		"KEY=":             "KEY",
	}
	for line, want := range cases {
		got, ok := envLineKey(line)
		if !ok || got != want {
			t.Errorf("envLineKey(%q) = %q,%v; want %q,true", line, got, ok, want)
		}
	}
	for _, line := range []string{"", "# KEY=value", "noequals", "=value"} {
		if _, ok := envLineKey(line); ok {
			t.Errorf("envLineKey(%q) ok=true, want false", line)
		}
	}
}

func TestNU2PruneCredentialKeysExportPrefixAndSpaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credentials.env")
	content := "# a comment\n\nexport SHARED_KEY=aaa\nSPACED_KEY = bbb\nKEEP_KEY=ccc\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	removed := config.Config{}
	removed.Panel.TokenEnv = "SPACED_KEY"
	removed.Machine = &config.MachineConfig{TokenEnv: "SHARED_KEY"}
	if err := pruneCredentialKeys(path, []config.Config{removed}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)
	if strings.Contains(got, "SHARED_KEY") || strings.Contains(got, "SPACED_KEY") {
		t.Fatalf("keys not pruned:\n%s", got)
	}
	if !strings.Contains(got, "# a comment") || !strings.Contains(got, "KEEP_KEY=ccc") {
		t.Fatalf("unrelated lines not preserved:\n%s", got)
	}
}

func TestNU2MergeCredentialsPreservesFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "credentials.env")
	original := "# header comment\nOTHER_KEY=keep-me\nTARGET_KEY=old\n"
	if err := os.WriteFile(src, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mergeCredentials(src, src, "TARGET_KEY", "new-value"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(src)
	got := string(data)
	for _, want := range []string{"# header comment", "OTHER_KEY=keep-me", "TARGET_KEY=new-value"} {
		if !strings.Contains(got, want) {
			t.Fatalf("merged file missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "TARGET_KEY=old") {
		t.Fatalf("old value survived:\n%s", got)
	}
	// Appending a fresh key keeps existing content.
	if err := mergeCredentials(src, src, "FRESH_KEY", "v1"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(src)
	if !strings.Contains(string(data), "FRESH_KEY=v1") || !strings.Contains(string(data), "OTHER_KEY=keep-me") {
		t.Fatalf("append broke file:\n%s", data)
	}
}

func TestNU2MergeCredentialsReadErrorAborts(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.env")
	// A directory as the source makes ReadFile fail with a non-NotExist
	// error; that must abort instead of treating the file as empty.
	if err := mergeCredentials(dir, dst, "K", "v"); err == nil {
		t.Fatal("expected error for unreadable credentials source")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("destination written despite read failure: %v", err)
	}
}

func TestNU2MergeCredentialsRejectsNewline(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "out.env")
	if err := mergeCredentials("", dst, "K", "a\nINJECTED=1"); err == nil {
		t.Fatal("newline in credential value accepted")
	}
}

func TestNU2WriteInstallMetaVersionedLatestAndVersionPreserved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "install-meta.json")
	root := &config.RootConfig{}
	mk := func(url string, nodeID int) config.Config {
		c := config.Config{}
		c.Panel.URL = url
		c.Panel.NodeID = nodeID
		c.Kernel.Type = "singbox"
		return c
	}
	root.Instances = []config.Config{mk("https://a.example", 1), mk("https://b.example", 2)}

	if err := writeInstallMetaVersioned(path, root, "v1.0.0", ""); err != nil {
		t.Fatal(err)
	}
	meta, err := loadInstallMeta(path)
	if err != nil {
		t.Fatal(err)
	}
	lastID, err := root.Instances[1].AutoInstanceID()
	if err != nil {
		t.Fatal(err)
	}
	if meta.LatestInstanceID != lastID {
		t.Fatalf("latest_instance_id = %q, want last instance %q", meta.LatestInstanceID, lastID)
	}
	// An unversioned rewrite keeps the recorded version.
	if err := writeInstallMetaVersioned(path, root, "", ""); err != nil {
		t.Fatal(err)
	}
	meta, err = loadInstallMeta(path)
	if err != nil {
		t.Fatal(err)
	}
	if meta.Version != "v1.0.0" {
		t.Fatalf("version clobbered: %q", meta.Version)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("install-meta mode = %o, want 600", info.Mode().Perm())
	}
}

// The batch's property test: a config populated in every field the
// file structs know must survive a writeRootConfig round-trip with
// every field intact — top level, node instance, machine instance
// (including its node intervals, F-N-01-53).
func TestNU2WriteRootConfigFullRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	root := &config.RootConfig{}
	root.Config.HealthPort = 65530
	root.Config.Log = config.LogConfig{Level: "debug", Output: "/var/log/node.log"}
	root.Config.Kernel = config.KernelConfig{
		Type: "singbox", ConfigDir: "/etc/snode", LogLevel: "warn",
		GeoDataDir: "/geo", CustomConfig: "/custom.json",
		CustomRoute:    []map[string]any{{"action": "route"}},
		CustomOutbound: []map[string]any{{"tag": "direct"}},
	}
	root.Config.Node = config.NodeConfig{PushInterval: 11, PullInterval: 12, TrackInterval: 13, DeviceReportInterval: 14}
	root.Config.WS = config.WSConfig{StatusInterval: 21, HandshakeTimeout: 22, BackoffInitial: 23, BackoffMax: 24, DiscoveryInterval: 25}
	root.Config.Runtime = config.RuntimeConfig{GoMemLimit: "512MiB", GoGCPercent: 77}
	root.Config.Cert = config.CertConfig{
		AutoTLS: true, Domain: "top.example", Email: "a@b.example",
		CertFile: "/cert.pem", KeyFile: "/key.pem", CertDir: "/certs",
		HTTPPort: 8080, CertMode: "dns", DNSProvider: "cloudflare",
		DNSEnv: map[string]string{"CF_API_TOKEN": "tok"},
	}
	root.Config.Log3 = config.Log3Config{DataDir: "/var/log3-top", PollEverySeconds: 31}
	root.Config.Standalone = &config.StandaloneConfig{Enabled: true}

	node := config.Config{InstanceID: "node-1", HealthPort: 65531}
	node.Panel = config.PanelConfig{URL: "https://panel.example", Token: "direct-tok", TokenEnv: "ENV_NODE", NodeID: 7, NodeType: "vless"}
	node.Kernel = config.KernelConfig{Type: "xray", ConfigDir: "/etc/snode/instances/node-1", LogLevel: "error", GeoDataDir: "/geo2", CustomConfig: "/c2.json"}
	node.Log = config.LogConfig{Level: "info", Output: "stdout"}
	node.Node = config.NodeConfig{PushInterval: 41, PullInterval: 42, TrackInterval: 43, DeviceReportInterval: 44}
	node.WS = config.WSConfig{StatusInterval: 51, HandshakeTimeout: 52, BackoffInitial: 53, BackoffMax: 54, DiscoveryInterval: 55}
	node.Runtime = config.RuntimeConfig{GoMemLimit: "256MiB", GoGCPercent: 66}
	node.Cert = config.CertConfig{Domain: "node.example", CertMode: "self"}
	node.Log3 = config.Log3Config{DataDir: "/var/log3-node"}
	node.Standalone = &config.StandaloneConfig{Enabled: true}
	node.Nodes = []config.NodeEntry{{NodeID: 3, NodeType: "trojan"}}

	mach := config.Config{InstanceID: "mach-1"}
	mach.Panel = config.PanelConfig{URL: "https://panel.example"}
	mach.Kernel = config.KernelConfig{Type: "singbox", ConfigDir: "/etc/snode/instances/mach-1"}
	mach.Log = config.LogConfig{Level: "info", Output: "stdout"}
	mach.Machine = &config.MachineConfig{MachineID: 9, Token: "mtok", TokenEnv: "ENV_MACH", DiagnosticsASNTable: "/asn.mmdb"}
	mach.Node = config.NodeConfig{DeviceReportInterval: 99, PushInterval: 98}

	root.Instances = []config.Config{node, mach}
	if err := writeRootConfig(path, root); err != nil {
		t.Fatalf("writeRootConfig: %v", err)
	}
	loaded, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if loaded.HealthPort != 65530 {
		t.Errorf("top-level health_port lost: %d", loaded.HealthPort)
	}
	if loaded.Kernel.GeoDataDir != "/geo" || loaded.Kernel.CustomConfig != "/custom.json" ||
		len(loaded.Kernel.CustomRoute) != 1 || len(loaded.Kernel.CustomOutbound) != 1 {
		t.Errorf("top-level kernel fields lost: %+v", loaded.Kernel)
	}
	if loaded.Node.DeviceReportInterval != 14 || loaded.WS.DiscoveryInterval != 25 ||
		loaded.Runtime.GoGCPercent != 77 || loaded.Cert.DNSProvider != "cloudflare" ||
		loaded.Cert.DNSEnv["CF_API_TOKEN"] != "tok" || loaded.Log3.DataDir != "/var/log3-top" ||
		loaded.Standalone == nil || !loaded.Standalone.Enabled {
		t.Errorf("top-level shared sections lost: node=%+v ws=%+v runtime=%+v cert=%+v log3=%+v standalone=%+v",
			loaded.Node, loaded.WS, loaded.Runtime, loaded.Cert, loaded.Log3, loaded.Standalone)
	}
	instances := normalizeRootInstances(loaded)
	if len(instances) != 2 {
		t.Fatalf("instances = %d, want 2", len(instances))
	}
	gotNode := instances[0]
	if gotNode.Panel.Token != "direct-tok" || gotNode.Panel.NodeType != "vless" ||
		gotNode.HealthPort != 65531 || gotNode.WS.BackoffMax != 54 ||
		gotNode.Cert.Domain != "node.example" || gotNode.Log3.DataDir != "/var/log3-node" ||
		gotNode.Standalone == nil || len(gotNode.Nodes) != 1 || gotNode.Nodes[0].NodeID != 3 ||
		gotNode.Runtime.GoMemLimit != "256MiB" || gotNode.Kernel.GeoDataDir != "/geo2" {
		t.Errorf("node instance fields lost: %+v", gotNode)
	}
	gotMach := instances[1]
	if gotMach.Machine == nil || gotMach.Machine.Token != "mtok" || gotMach.Machine.DiagnosticsASNTable != "/asn.mmdb" {
		t.Errorf("machine fields lost: %+v", gotMach.Machine)
	}
	if gotMach.Node.DeviceReportInterval != 99 || gotMach.Node.PushInterval != 98 {
		t.Errorf("machine-mode node intervals lost (F-N-01-53): %+v", gotMach.Node)
	}
}

func TestNU2EffectiveHealthPortFirstInstance(t *testing.T) {
	root := &config.RootConfig{}
	a := config.Config{}
	a.Panel.URL = "https://a.example"
	b := config.Config{HealthPort: 8080}
	b.Panel.URL = "https://b.example"
	root.Instances = []config.Config{a, b}
	port, err := effectiveHealthPort(root)
	if err != nil {
		t.Fatal(err)
	}
	if port != 0 {
		t.Fatalf("first instance has no port; runtime binds none, got %d", port)
	}
	legacy := &config.RootConfig{}
	legacy.Config.HealthPort = 65000
	legacy.Config.Panel.URL = "https://a.example"
	port, err = effectiveHealthPort(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if port != 65000 {
		t.Fatalf("legacy top-level port: got %d", port)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = old
	buf := make([]byte, 4096)
	n, _ := r.Read(buf)
	return string(buf[:n])
}

func TestNU2RunConfigHealthPort(t *testing.T) {
	dir := t.TempDir()
	// First instance without a port, second with one: runtime binds
	// none, so nothing may be printed.
	p1 := filepath.Join(dir, "multi.yml")
	content := "instances:\n  - panel:\n      url: \"https://a.example\"\n    kernel:\n      type: \"singbox\"\n      config_dir: \"/tmp/k\"\n    log:\n      level: \"info\"\n      output: \"stdout\"\n  - panel:\n      url: \"https://b.example\"\n    kernel:\n      type: \"singbox\"\n      config_dir: \"/tmp/k2\"\n    log:\n      level: \"info\"\n      output: \"stdout\"\n    health_port: 8080\n"
	if err := os.WriteFile(p1, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var runErr error
	out := captureStdout(t, func() { runErr = runConfigHealthPort([]string{"--config", p1}) })
	if runErr != nil {
		t.Fatalf("health-port multi: %v", runErr)
	}
	if strings.TrimSpace(out) != "" {
		t.Fatalf("expected no port printed, got %q", out)
	}
	// Legacy top-level port is reported.
	p2 := filepath.Join(dir, "legacy.yml")
	if err := os.WriteFile(p2, []byte("panel:\n  url: \"https://a.example\"\nhealth_port: 65001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out = captureStdout(t, func() { runErr = runConfigHealthPort([]string{"--config", p2}) })
	if runErr != nil || strings.TrimSpace(out) != "65001" {
		t.Fatalf("legacy port: out=%q err=%v", out, runErr)
	}
	// Corrupt config is an error; a missing file is silent.
	p3 := filepath.Join(dir, "bad.yml")
	if err := os.WriteFile(p3, []byte("instances: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runConfigHealthPort([]string{"--config", p3}); err == nil {
		t.Fatal("corrupt config accepted silently")
	}
	if err := runConfigHealthPort([]string{"--config", filepath.Join(dir, "absent.yml")}); err != nil {
		t.Fatalf("missing file must be silent, got %v", err)
	}
}

func TestNU2ProbeHealthzBodyValidation(t *testing.T) {
	portOf := func(srv *httptest.Server) int {
		u := srv.URL
		n, err := strconv.Atoi(u[strings.LastIndex(u, ":")+1:])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer okSrv.Close()
	if got := probeHealthz(portOf(okSrv)); got != "ok" {
		t.Fatalf("node healthz: got %q", got)
	}
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer plainSrv.Close()
	if got := probeHealthz(portOf(plainSrv)); got != "down" {
		t.Fatalf("foreign 200 body must not count as health, got %q", got)
	}
	startingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"starting"}`))
	}))
	defer startingSrv.Close()
	if got := probeHealthz(portOf(startingSrv)); got != "down" {
		t.Fatalf("503 starting must be down, got %q", got)
	}
}

func TestNU2RollbackOneBinary(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "snode")
	backup := target + ".bak"
	if err := os.WriteFile(target, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := rollbackOneBinary(target, backup); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(target)
	if string(data) != "old" {
		t.Fatalf("rollback restored %q, want old", data)
	}
	// No backup: pre-upgrade state was "absent" — target is removed.
	target2 := filepath.Join(dir, "sctl")
	if err := os.WriteFile(target2, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := rollbackOneBinary(target2, target2+".bak"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target2); !os.IsNotExist(err) {
		t.Fatalf("target should be removed, stat err = %v", err)
	}
}

func TestNU2RedactPanelForDisplay(t *testing.T) {
	got := redactPanelForDisplay("https://user:secret@panel.example/path")
	if strings.Contains(got, "secret") {
		t.Fatalf("credential leaked in display value: %q", got)
	}
	if got := redactPanelForDisplay("https://panel.example"); got != "https://panel.example" {
		t.Fatalf("plain URL altered: %q", got)
	}
}

func TestNU2ValidateServicePassthrough(t *testing.T) {
	if err := validateServicePassthrough([]string{"--no-pager"}); err != nil {
		t.Fatalf("flag rejected: %v", err)
	}
	if err := validateServicePassthrough([]string{"-n", "100"}); err != nil {
		t.Fatalf("flag+value rejected: %v", err)
	}
	if err := validateServicePassthrough([]string{"other.service"}); err == nil {
		t.Fatal("positional unit name accepted")
	}
}

func TestNU2OpLockExclusion(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), ".sctl.lock")
	release, err := acquireOpLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireOpLock(lockPath); err == nil {
		t.Fatal("second concurrent lock acquisition succeeded")
	}
	release()
	release2, err := acquireOpLock(lockPath)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	release2()
}

func TestNU2RunConfigInitRejectsInvalidInput(t *testing.T) {
	dir := t.TempDir()
	base := func() []string {
		return []string{
			"--config", filepath.Join(dir, "config.yml"),
			"--output", filepath.Join(dir, "config.yml"),
			"--mode", "node",
			"--panel-url", "https://panel.example",
			"--node-id", "7",
			"--kernel", "singbox",
			"--token", "tok",
		}
	}
	cases := map[string]func([]string) []string{
		"bad mode": func(a []string) []string {
			a[5] = "sideways"
			return a
		},
		"unknown arg": func(a []string) []string {
			return append(a, "--bogus", "x")
		},
		"trailing flag": func(a []string) []string {
			return append(a, "--node-type")
		},
		"bad panel url": func(a []string) []string {
			a[7] = "not-a-url"
			return a
		},
		"bad kernel": func(a []string) []string {
			a[11] = "nginx"
			return a
		},
	}
	for name, mutate := range cases {
		cfgPath := filepath.Join(dir, "config.yml")
		_ = os.Remove(cfgPath)
		if err := runConfigInit(mutate(base())); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Errorf("%s: config written despite invalid input", name)
		}
	}
	// Out-of-range health port.
	args := append(base(), "--health-port", "70000")
	if err := runConfigInit(args); err == nil {
		t.Error("health-port 70000 accepted")
	}
}

func TestNU2RunBindAddRejectsReservedFlags(t *testing.T) {
	if err := runBindAdd("node", []string{"--config", "/tmp/evil.yml", "--panel-url", "https://p.example", "--token", "t", "--node-id", "1"}); err == nil {
		t.Fatal("bind accepted a --config override")
	}
}

func TestNU2RunConfigInitTokenNewlineRollsBack(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	credPath := filepath.Join(dir, "credentials.env")
	err := runConfigInit([]string{
		"--config", cfgPath,
		"--output", cfgPath,
		"--credentials-in", credPath,
		"--credentials-out", credPath,
		"--mode", "node",
		"--panel-url", "https://panel.example",
		"--node-id", "7",
		"--kernel", "singbox",
		"--token", "bad\nINJECTED=1",
	})
	if err == nil {
		t.Fatal("newline token accepted")
	}
	if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
		t.Fatalf("config left behind after failed init: %v", statErr)
	}
}
