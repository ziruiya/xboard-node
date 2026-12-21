package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/httpua"
	"gopkg.in/yaml.v3"
)

const (
	defaultConfigPath      = "/etc/snode/config.yml"
	defaultMetaPath        = "/etc/snode/install-meta.json"
	defaultCredentialsPath = "/etc/snode/credentials.env"
	defaultBinaryPath      = "/usr/local/bin/snode"
	defaultCLIPath         = "/usr/local/bin/sctl"
	serviceName            = "snode.service"
	serviceFilePath        = "/etc/systemd/system/snode.service"
	defaultInstallRoot     = "/etc/snode"

	// Pre-rename install layout, recognised only so upgrade can
	// migrate an existing install to the neutral names above.
	legacyConfigPath      = "/etc/xboard-node/config.yml"
	legacyMetaPath        = "/etc/xboard-node/install-meta.json"
	legacyCredentialsPath = "/etc/xboard-node/credentials.env"
	legacyBinaryPath      = "/usr/local/bin/xboard-node"
	legacyCLIPath         = "/usr/local/bin/xbctl"
	legacyServiceName     = "xboard-node.service"
	legacyServiceFilePath = "/etc/systemd/system/xboard-node.service"
	legacyInstallRoot     = "/etc/xboard-node"
	legacyCLISymlink      = "/usr/bin/xbctl"
	defaultCLISymlink     = "/usr/bin/sctl"
)

var (
	version   = "dev"
	buildTime = "unknown"

	// downloadBase is the first-party release source for this fork. It must
	// stay identical to install.sh's DEFAULT_DOWNLOAD_BASE (F-N-01-15).
	// SNODE_DOWNLOAD_BASE, when set, overrides it (FP-N-08/09); the
	// SHA256SUMS manifest is always derived from the same effective
	// base as the artifacts (FIX-N1 same-source rule).
	downloadBase = "https://github.com/ziruiya/xboard-node/releases"
)

// effectiveDownloadBase returns SNODE_DOWNLOAD_BASE when set,
// otherwise the built-in downloadBase default.
func effectiveDownloadBase() string {
	if v := os.Getenv("SNODE_DOWNLOAD_BASE"); v != "" {
		return strings.TrimSuffix(v, "/")
	}
	return downloadBase
}

type instanceRow struct {
	ID      string `json:"id"`
	Mode    string `json:"mode"`
	Panel   string `json:"panel"`
	Target  string `json:"target"`
	Service string `json:"service"`
	Health  string `json:"health"`
}

type fileRootConfig struct {
	Log        *fileLogConfig           `yaml:"log,omitempty"`
	Kernel     *fileKernelConfig        `yaml:"kernel,omitempty"`
	Node       *fileNodeConfig          `yaml:"node,omitempty"`
	WS         *config.WSConfig         `yaml:"ws,omitempty"`
	Runtime    *fileRuntimeConfig       `yaml:"runtime,omitempty"`
	Cert       *config.CertConfig       `yaml:"cert,omitempty"`
	Log3       *config.Log3Config       `yaml:"log3,omitempty"`
	HealthPort int                      `yaml:"health_port,omitempty"`
	Standalone *config.StandaloneConfig `yaml:"standalone,omitempty"`
	Instances  []fileInstance           `yaml:"instances,omitempty"`
}

type fileInstance struct {
	ID         string                   `yaml:"id,omitempty"`
	Panel      filePanelConfig          `yaml:"panel"`
	Node       *fileNodeConfig          `yaml:"node,omitempty"`
	Kernel     fileKernelConfig         `yaml:"kernel"`
	Log        fileLogConfig            `yaml:"log"`
	Runtime    *fileRuntimeConfig       `yaml:"runtime,omitempty"`
	HealthPort int                      `yaml:"health_port,omitempty"`
	Machine    *fileMachineConfig       `yaml:"machine,omitempty"`
	Standalone *config.StandaloneConfig `yaml:"standalone,omitempty"`
	Log3       *config.Log3Config       `yaml:"log3,omitempty"`
	Cert       *config.CertConfig       `yaml:"cert,omitempty"`
	WS         *config.WSConfig         `yaml:"ws,omitempty"`
	Nodes      []config.NodeEntry       `yaml:"nodes,omitempty"`
}

type filePanelConfig struct {
	URL      string `yaml:"url"`
	Token    string `yaml:"token,omitempty"`
	TokenEnv string `yaml:"token_env,omitempty"`
	NodeID   int    `yaml:"node_id,omitempty"`
	NodeType string `yaml:"node_type,omitempty"`
}

type fileMachineConfig struct {
	MachineID           int    `yaml:"machine_id"`
	Token               string `yaml:"token,omitempty"`
	TokenEnv            string `yaml:"token_env,omitempty"`
	DiagnosticsASNTable string `yaml:"diagnostics_asn_table,omitempty"`
}

type fileNodeConfig struct {
	PushInterval         int `yaml:"push_interval,omitempty"`
	PullInterval         int `yaml:"pull_interval,omitempty"`
	TrackInterval        int `yaml:"track_interval,omitempty"`
	DeviceReportInterval int `yaml:"device_report_interval,omitempty"`
}

type fileKernelConfig struct {
	Type         string           `yaml:"type"`
	ConfigDir    string           `yaml:"config_dir"`
	LogLevel     string           `yaml:"log_level,omitempty"`
	GeoDataDir   string           `yaml:"geo_data_dir,omitempty"`
	CustomConfig string           `yaml:"custom_config,omitempty"`
	CustomRoute  []map[string]any `yaml:"custom_route,omitempty"`
	CustomOut    []map[string]any `yaml:"custom_outbound,omitempty"`
}

type fileLogConfig struct {
	Level  string `yaml:"level,omitempty"`
	Output string `yaml:"output,omitempty"`
}

type fileRuntimeConfig struct {
	GoMemLimit  string `yaml:"gomemlimit,omitempty"`
	GoGCPercent int    `yaml:"gogc,omitempty"`
}

type instanceSummary struct {
	ID         string `json:"id"`
	PanelURL   string `json:"panel_url"`
	Mode       string `json:"mode"`
	NodeID     *int   `json:"node_id"`
	MachineID  *int   `json:"machine_id"`
	HealthPort int    `json:"health_port"`
}

type installMeta struct {
	ConfigMode       string            `json:"config_mode"`
	Version          string            `json:"version"`
	LatestInstanceID string            `json:"latest_instance_id"`
	InstanceCount    int               `json:"instance_count"`
	Instances        []instanceSummary `json:"instances"`
	UpdatedAt        string            `json:"updated_at"`
}

func loadInstallMeta(path string) (*installMeta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	meta := &installMeta{}
	if err := json.Unmarshal(data, meta); err != nil {
		return nil, fmt.Errorf("parse install meta: %w", err)
	}
	return meta, nil
}

// acquireOpLock takes an exclusive, non-blocking flock on lockPath so
// concurrent sctl read-modify-write operations (bind, unbind, config
// init, upgrade, uninstall) cannot interleave and lose each other's
// updates (F-N-01-42). It returns a release function.
func acquireOpLock(lockPath string) (func(), error) {
	if dir := filepath.Dir(lockPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create lock dir: %w", err)
		}
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another sctl operation is in progress (lock %s): %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// opLockPath derives the lock file guarding operations on the install
// rooted at the given config/meta path.
func opLockPath(anchorPath string) string {
	return filepath.Join(filepath.Dir(anchorPath), ".sctl.lock")
}

// loadRootConfigLenient parses a config for READ-ONLY use. Unlike
// loadWritableRootConfig it does not refuse configs carrying keys the
// file structs cannot round-trip: read paths (health probing, meta
// refresh) must not silently degrade just because the config also
// carries a field only the write path cannot preserve (NU-2 登记③).
func loadRootConfigLenient(path string) (*config.RootConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rc := &config.RootConfig{}
	if err := yaml.Unmarshal(data, rc); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return rc, nil
}

// effectiveHealthPort mirrors the node runtime: the health listener is
// started for the FIRST normalised instance only (cmd/xboard-node
// main.go startHealth on instances[0]); a legacy single-instance config
// resolves to its top-level health_port through the same path.
func effectiveHealthPort(root *config.RootConfig) (int, error) {
	instances, err := root.NormalizeInstances()
	if err != nil {
		return 0, err
	}
	if len(instances) == 0 {
		return 0, nil
	}
	return instances[0].HealthPort, nil
}

// envLineKey extracts the variable name from one credentials.env line,
// tolerating leading whitespace, an "export " prefix and spaces around
// the key (F-N-01-33). ok is false for blank lines and comments.
func envLineKey(line string) (key string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", false
	}
	trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "export "))
	idx := strings.Index(trimmed, "=")
	if idx < 0 {
		return "", false
	}
	key = strings.TrimSpace(trimmed[:idx])
	if key == "" {
		return "", false
	}
	return key, true
}

// normalizePanelURLForMatch canonicalises a panel URL for binding
// lookup so trailing slashes and scheme/host case do not cause
// false "binding not found" results (F-N-01-26).
func normalizePanelURLForMatch(raw string) string {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return strings.TrimSuffix(trimmed, "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u.String()
}

// releaseVersionPattern is the only shape accepted for --version: a
// plain release tag. Anything else could rewrite the download URL
// path semantics (F-N-01-33).
var releaseVersionPattern = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$`)

func validReleaseVersion(v string) bool {
	return v == "latest" || releaseVersionPattern.MatchString(v)
}

// parseVersionOutput extracts the bare version token from
// "<prog> vX.Y.Z (built ...)" version output (F-N-01-18).
func parseVersionOutput(out string) string {
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) >= 2 {
		return fields[1]
	}
	if len(fields) == 1 {
		return fields[0]
	}
	return ""
}

// sameVersion compares two version strings ignoring a leading "v".
func sameVersion(a, b string) bool {
	return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v")
}

// redactPanelForDisplay strips credentials embedded in a panel URL
// (userinfo) and control characters before terminal display
// (F-N-01-60).
func redactPanelForDisplay(raw string) string {
	out := raw
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		out = u.Redacted()
	}
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, out)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}
	switch args[0] {
	case "status":
		return runStatus()
	case "list":
		return runList(args[1:])
	case "instance":
		return runInstance(args[1:])
	case "service":
		return runService(args[1:])
	case "logs", "log":
		return runService([]string{"logs"})
	case "health":
		return runHealth()
	case "bind":
		return runBind(args[1:])
	case "bind-node":
		return runBind(append([]string{"add-node"}, args[1:]...))
	case "bind-machine":
		return runBind(append([]string{"add-machine"}, args[1:]...))
	case "unbind-node":
		return runBind(append([]string{"remove-node"}, args[1:]...))
	case "unbind-machine":
		return runBind(append([]string{"remove-machine"}, args[1:]...))
	case "start", "stop", "restart", "enable", "disable":
		return runService(args)
	case "upgrade":
		return runUpgrade(args[1:])
	case "uninstall":
		return runUninstall(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("sctl %s (built %s)\n", version, buildTime)
		return nil
	case "config":
		return runConfig(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command: %s", args[0])
	}
}

func printUsage() {
	fmt.Println(`sctl commands:
  sctl help
  sctl status
  sctl list [--output text|json]
  sctl instance list [--output text|json]
  sctl instance get <id> [--output text|json]
  sctl config init --mode node|machine --panel-url URL --token TOKEN [flags]
  sctl config health-port [--config PATH]
  sctl service status|start|stop|restart|enable|disable|logs
  sctl health
  sctl bind add-node --panel-url URL --token TOKEN --node-id ID [--node-type TYPE] [--kernel singbox|xray]
  sctl bind add-machine --panel-url URL --token TOKEN --machine-id ID [--kernel singbox|xray]
  sctl bind remove <instance-id>
  sctl bind remove-node --panel URL --node-id ID
  sctl bind remove-machine --panel URL --machine-id ID
  sctl upgrade [--version VERSION]
  sctl uninstall [--purge] [--yes]
  sctl version

shortcuts:
  sctl start|stop|restart        = sctl service start|stop|restart
  sctl log|logs                  = sctl service logs
  sctl bind-node ...             = sctl bind add-node ...
  sctl bind-machine ...          = sctl bind add-machine ...
  sctl unbind-node ...           = sctl bind remove-node ...
  sctl unbind-machine ...        = sctl bind remove-machine ...`)
}

func runStatus() error {
	fmt.Println("snode status")
	fmt.Println()

	// Version from install-meta.json
	ver := "unknown"
	if meta, err := loadInstallMetaCompat(); err == nil {
		ver = meta.Version
	}
	fmt.Printf("  version:  %s\n", ver)

	// Service status
	svc := systemctlState()
	fmt.Printf("  service:  %s\n", svc)

	// Health
	health := instanceAwareHealth()
	fmt.Printf("  health:   %s\n", health)
	fmt.Println()

	// Instance list
	rows, err := collectInstanceRows()
	if err != nil {
		fmt.Printf("  (no instances found: %v)\n", err)
		return nil
	}
	return printRows(rows, "text")
}

// validOutput enforces the --output enum instead of silently
// treating every non-"json" value as text (F-N-01-40).
func validOutput(output string) error {
	if output != "text" && output != "json" {
		return fmt.Errorf("invalid --output %q: want text or json", output)
	}
	return nil
}

func runList(args []string) error {
	output := parseOutput(args)
	if err := validOutput(output); err != nil {
		return err
	}
	rows, err := collectInstanceRows()
	if err != nil {
		return err
	}
	return printRows(rows, output)
}

func runInstance(args []string) error {
	if len(args) == 0 {
		return runList(nil)
	}
	if args[0] == "list" {
		return runList(args[1:])
	}
	if args[0] != "get" {
		return fmt.Errorf("unknown instance command: %s", args[0])
	}
	if len(args) < 2 {
		return errors.New("usage: sctl instance get <id> [--output text|json]")
	}
	id := args[1]
	output := parseOutput(args[2:])
	if err := validOutput(output); err != nil {
		return err
	}
	rows, err := collectInstanceRows()
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.ID == id {
			return printRows([]instanceRow{row}, output)
		}
	}
	return fmt.Errorf("instance not found: %s", id)
}

// systemctlPrefix returns the command prefix for systemctl/journalctl
// calls: root runs them directly, everyone else goes through sudo —
// the same rule the bind/upgrade/uninstall paths already follow
// (F-N-01-5).
func systemctlPrefix() []string {
	if os.Geteuid() == 0 {
		return nil
	}
	return []string{"sudo"}
}

// validateServicePassthrough checks extra args forwarded to
// systemctl status / journalctl stay within the target service's
// scope: flags are fine, but a bare positional argument could name a
// DIFFERENT unit and must never reach a sudo'd systemctl (F-N-01-9).
var serviceValueFlags = map[string]bool{
	"-n": true, "--lines": true, "--since": true, "--until": true,
	"-o": true, "--output": true,
}

func validateServicePassthrough(args []string) error {
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if i > 0 && serviceValueFlags[args[i-1]] {
			continue
		}
		return fmt.Errorf("unexpected argument %q: only flags for %s are accepted", a, serviceName)
	}
	return nil
}

func runService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sctl service <status|start|stop|restart|enable|disable|logs>")
	}
	sub := args[0]
	rest := args[1:]
	prefix := systemctlPrefix()
	switch sub {
	case "status":
		if err := validateServicePassthrough(rest); err != nil {
			return err
		}
		return runCommandChain(prefix, append([]string{"systemctl", "status", serviceName, "--no-pager"}, rest...)...)
	case "start", "stop", "restart", "enable", "disable":
		if err := validateServicePassthrough(rest); err != nil {
			return err
		}
		return runCommandChain(prefix, append([]string{"systemctl", sub, serviceName}, rest...)...)
	case "logs":
		if err := validateServicePassthrough(rest); err != nil {
			return err
		}
		if len(rest) == 0 {
			rest = []string{"-f"}
		}
		return runCommandChain(prefix, append([]string{"journalctl", "-u", serviceName}, rest...)...)
	default:
		return fmt.Errorf("unknown service command: %s", sub)
	}
}

// runCommandChain runs prefix+argv as a single command (prefix is
// empty for root, ["sudo"] otherwise).
func runCommandChain(prefix []string, argv ...string) error {
	full := append(append([]string{}, prefix...), argv...)
	return runCommand(full[0], full[1:]...)
}

func runHealth() error {
	h := instanceAwareHealth()
	fmt.Println(h)
	switch h {
	case "ok":
		return nil
	case "disabled":
		// F-N-01-10: a node with no health endpoint configured must
		// not be indistinguishable from a healthy one in automation.
		return errors.New("health check disabled: no health_port configured")
	default:
		return errors.New("health check failed")
	}
}

func runBind(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sctl bind <add-node|add-machine|remove-node|remove-machine> ...")
	}
	if err := ensureRoot("bind"); err != nil {
		return err
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "add-node":
		return runBindAdd("node", rest)
	case "add-machine":
		return runBindAdd("machine", rest)
	case "remove-node":
		panel, nodeID, err := parseRemoveNodeArgs(rest)
		if err != nil {
			return err
		}
		return removeBinding(panel, nodeID, 0, "")
	case "remove-machine":
		panel, machineID, err := parseRemoveMachineArgs(rest)
		if err != nil {
			return err
		}
		return removeBinding(panel, 0, machineID, "")
	case "remove":
		if len(rest) == 0 {
			return errors.New("usage: sctl bind remove <instance-id>")
		}
		return removeBinding("", 0, 0, rest[0])
	default:
		return fmt.Errorf("unknown bind command: %s", sub)
	}
}

// bindReservedFlags are owned by runBindAdd itself; letting caller
// args override them would let a bind write to arbitrary paths or
// flip the mode mid-operation (F-N-01-11).
var bindReservedFlags = map[string]bool{
	"--config": true, "--output": true,
	"--credentials-in": true, "--credentials-out": true,
	"--meta": true, "--install-root": true, "--mode": true,
}

func runBindAdd(mode string, args []string) error {
	for _, a := range args {
		name := a
		if idx := strings.Index(a, "="); idx >= 0 {
			name = a[:idx]
		}
		if bindReservedFlags[name] {
			return fmt.Errorf("flag %s is managed by bind and cannot be overridden", name)
		}
	}
	// Build configInit args from bind args
	initArgs := []string{
		"--mode", mode,
		"--config", defaultConfigPath,
		"--output", defaultConfigPath,
		"--credentials-in", defaultCredentialsPath,
		"--credentials-out", defaultCredentialsPath,
		"--meta", defaultMetaPath,
		"--install-root", defaultInstallRoot,
	}
	// Pass through remaining args (--panel-url, --token, --node-id, --machine-id, --kernel, etc.)
	initArgs = append(initArgs, args...)

	restore := snapshotFiles(defaultConfigPath, defaultCredentialsPath, defaultMetaPath)
	if err := runConfigInit(initArgs); err != nil {
		return fmt.Errorf("bind failed: %w", err)
	}
	// Restart service to pick up new config
	fmt.Println("Restarting service...")
	if err := runCommandTimeout(120*time.Second, "systemctl", "restart", serviceName); err != nil {
		// F-N-01-12: a failed restart previously left the new binding
		// on disk, silently taking effect at the next restart. Roll
		// the files back and restart once more on the old config.
		restore()
		_ = runCommandTimeout(120*time.Second, "systemctl", "restart", serviceName)
		return fmt.Errorf("service restart failed, binding rolled back: %w", err)
	}
	fmt.Println("Binding added successfully")
	return nil
}

func runUpgrade(args []string) error {
	if err := ensureRoot("upgrade"); err != nil {
		return err
	}
	if err := migrateLegacyInstallIfPresent(); err != nil {
		return err
	}

	targetVersion := "latest"
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--version":
			if i+1 >= len(args) {
				return errors.New("missing value for --version")
			}
			targetVersion = args[i+1]
			i++
		default:
			return fmt.Errorf("unknown upgrade arg: %s", args[i])
		}
	}
	// F-N-01-33: the version is spliced into the download URL path;
	// only plain release tags may pass.
	if !validReleaseVersion(targetVersion) {
		return fmt.Errorf("invalid --version %q: want a release tag like v1.2.3 or latest", targetVersion)
	}

	releaseLock, err := acquireOpLock(opLockPath(defaultMetaPath))
	if err != nil {
		return err
	}
	defer releaseLock()

	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported architecture: %s", arch)
	}

	fmt.Println("Starting upgrade...")

	binaryDir := filepath.Dir(defaultBinaryPath)
	cliDir := filepath.Dir(defaultCLIPath)
	newBinary := filepath.Join(binaryDir, ".snode.new")
	newCLI := filepath.Join(cliDir, ".sctl.new")

	binaryArtifact := fmt.Sprintf("snode-linux-%s", arch)
	cliArtifact := fmt.Sprintf("sctl-linux-%s", arch)
	binaryURL := resolveDownloadURL(binaryArtifact, targetVersion)
	cliURL := resolveDownloadURL(cliArtifact, targetVersion)

	// Drop stale temp files from an interrupted earlier upgrade;
	// downloads are created exclusively and must not adopt whatever
	// already sits at the fixed temp path (F-N-01-13).
	_ = os.Remove(newBinary)
	_ = os.Remove(newCLI)

	fmt.Printf("Downloading %s...\n", binaryURL)
	if err := downloadVerifiedFile(binaryURL, binaryArtifact, targetVersion, newBinary); err != nil {
		return fmt.Errorf("download binary: %w", err)
	}

	fmt.Printf("Downloading %s...\n", cliURL)
	if err := downloadVerifiedFile(cliURL, cliArtifact, targetVersion, newCLI); err != nil {
		os.Remove(newBinary)
		return fmt.Errorf("download sctl: %w", err)
	}

	if err := os.Chmod(newBinary, 0o755); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("chmod binary: %w", err))
	}
	if err := os.Chmod(newCLI, 0o755); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("chmod sctl: %w", err))
	}

	// Validate downloaded binaries: they must run, report a version,
	// and — when a concrete release was requested — report THAT
	// version, all under a timeout (F-N-01-17). Execution happens
	// only after SHA256 verification in downloadVerifiedFile.
	for _, probe := range []struct {
		path string
		arg  string
		name string
	}{
		{newBinary, "-v", "binary"},
		{newCLI, "version", "sctl"},
	} {
		got, err := runVersionProbe(probe.path, probe.arg)
		if err != nil {
			return cleanupFiles(newBinary, newCLI, fmt.Errorf("%s version check failed: %w", probe.name, err))
		}
		if got == "" {
			return cleanupFiles(newBinary, newCLI, fmt.Errorf("%s version check failed: no version in output", probe.name))
		}
		if targetVersion != "latest" && !sameVersion(got, targetVersion) {
			return cleanupFiles(newBinary, newCLI, fmt.Errorf("%s version check failed: got %s, want %s", probe.name, got, targetVersion))
		}
	}

	// Backup existing binaries
	backupBinary := defaultBinaryPath + ".bak"
	backupCLI := defaultCLIPath + ".bak"
	// Backup existing binaries
	if fileExists(defaultBinaryPath) {
		if err := copyFile(defaultBinaryPath, backupBinary); err != nil {
			return cleanupFiles(newBinary, newCLI, fmt.Errorf("backup binary: %w", err))
		}
	}
	if fileExists(defaultCLIPath) {
		if err := copyFile(defaultCLIPath, backupCLI); err != nil {
			return cleanupFiles(newBinary, newCLI, fmt.Errorf("backup sctl: %w", err))
		}
	}

	// rollback restores both binaries to their pre-upgrade state and
	// restarts the service on them. It reports honestly whether the
	// restore fully succeeded — including the no-backup case, where
	// the pre-upgrade state was "not installed" (F-N-01-20/23).
	rollback := func(reason string) error {
		fmt.Printf("Upgrade failed (%s), rolling back...\n", reason)
		restored := rollbackBinaries(
			[2]string{defaultBinaryPath, backupBinary},
			[2]string{defaultCLIPath, backupCLI},
		)
		daemonReloadWarn()
		if e := runCommandTimeout(120*time.Second, "systemctl", "restart", serviceName); e != nil {
			return fmt.Errorf("upgrade failed (%s) and rollback restart failed: %w", reason, e)
		}
		if restored {
			return fmt.Errorf("upgrade failed: %s, rolled back successfully", reason)
		}
		return fmt.Errorf("upgrade failed: %s, partial rollback, check binary state manually", reason)
	}

	// Atomic rename
	if err := os.Rename(newBinary, defaultBinaryPath); err != nil {
		return cleanupFiles(newBinary, newCLI, fmt.Errorf("replace binary: %w", err))
	}
	if err := os.Rename(newCLI, defaultCLIPath); err != nil {
		// F-N-01-20: the node binary is already replaced; restoring
		// it is part of the failure report, not a silent best effort.
		if rbErr := rollbackOneBinary(defaultBinaryPath, backupBinary); rbErr != nil {
			os.Remove(newCLI)
			return fmt.Errorf("replace sctl: %w (rollback of node binary also failed: %v)", err, rbErr)
		}
		os.Remove(newCLI)
		return fmt.Errorf("replace sctl: %w (node binary rolled back)", err)
	}

	// Recreate /usr/bin/sctl symlink and drop the legacy one.
	_ = os.Remove(legacyCLISymlink)
	_ = os.Remove(defaultCLISymlink)
	if err := os.Symlink(defaultCLIPath, defaultCLISymlink); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: recreate %s symlink: %v\n", defaultCLISymlink, err)
	}

	// Restart service
	fmt.Println("Restarting service...")
	daemonReloadWarn()
	if err := runCommandTimeout(120*time.Second, "systemctl", "restart", serviceName); err != nil {
		return rollback(fmt.Sprintf("service restart failed: %v", err))
	}

	// F-N-01-24: do not discard the rollback binaries until the new
	// binary has proven it stays up — probe /healthz (when configured)
	// for a grace period first; on failure roll back like a restart
	// failure.
	if !waitForHealthz(15 * time.Second) {
		return rollback("service did not become healthy")
	}

	// Clean up backups (F-N-01-17: leftovers are reported, not silent).
	for _, bak := range []string{backupBinary, backupCLI} {
		if err := os.Remove(bak); err != nil && !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Warning: remove backup %s: %v\n", bak, err)
		}
	}

	// Update install-meta.json. Every failure here is a loud warning,
	// never a silent skip (NU-2 登记③ / F-N-01-19/25): the meta is
	// what `sctl list` shows, and a stale meta after a successful
	// upgrade is exactly the silent degradation being removed.
	newVer, probeErr := runVersionProbe(defaultBinaryPath, "-v")
	if probeErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not read upgraded version: %v\n", probeErr)
		newVer = ""
	}
	if root, err := loadRootConfigLenient(defaultConfigPath); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: install meta not updated (config load failed): %v\n", err)
	} else if instances, err := root.NormalizeInstances(); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: install meta not updated (normalize instances failed): %v\n", err)
	} else {
		latestID, idErr := latestInstanceID(instances)
		if idErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: install meta latest instance id unavailable: %v\n", idErr)
		}
		if err := writeInstallMetaVersioned(defaultMetaPath, root, newVer, latestID); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: install meta not updated: %v\n", err)
		}
	}

	dispVer := newVer
	if dispVer == "" {
		dispVer = "unknown"
	}
	fmt.Printf("Upgrade complete (version: %s)\n", dispVer)
	return nil
}

// rollbackOneBinary restores target from its backup; when no backup
// exists the pre-upgrade state was "absent", so the replacement is
// removed instead. Either way the pre-upgrade state is restored.
func rollbackOneBinary(target, backup string) error {
	if fileExists(backup) {
		return os.Rename(backup, target)
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// rollbackBinaries restores every (target, backup) pair and reports
// whether ALL of them were restored.
func rollbackBinaries(pairs ...[2]string) bool {
	ok := true
	for _, p := range pairs {
		if err := rollbackOneBinary(p[0], p[1]); err != nil {
			fmt.Printf("Warning: rollback of %s failed: %v\n", p[0], err)
			ok = false
		}
	}
	return ok
}

// daemonReloadWarn runs systemctl daemon-reload and surfaces failure
// instead of discarding it (F-N-01-22).
func daemonReloadWarn() {
	if err := runCommandTimeout(60*time.Second, "systemctl", "daemon-reload"); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: systemctl daemon-reload failed: %v\n", err)
	}
}

// runVersionProbe runs a binary's version mode under a timeout and
// returns the bare version token from its output.
func runVersionProbe(path string, arg string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, arg).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("version probe %s %s: %w (%s)", path, arg, err, strings.TrimSpace(string(out)))
	}
	return parseVersionOutput(string(out)), nil
}

func runUninstall(args []string) error {
	if err := ensureRoot("uninstall"); err != nil {
		return err
	}

	purge := false
	yes := false
	for _, a := range args {
		switch a {
		case "--purge":
			purge = true
		case "--yes", "-y":
			yes = true
		default:
			// F-N-01-26: a mistyped flag must not silently change
			// what gets uninstalled.
			return fmt.Errorf("unknown uninstall arg: %s", a)
		}
	}

	if !yes {
		fmt.Print("Proceed with uninstall? [y/N]: ")
		var answer string
		if _, err := fmt.Scanln(&answer); err != nil {
			// F-N-01-20: closed stdin / EOF is a cancellation with a
			// reason the operator can see, not a mystery.
			fmt.Printf("Uninstall cancelled (no confirmation read: %v)\n", err)
			return nil
		}
		if answer != "y" && answer != "Y" {
			fmt.Println("Uninstall cancelled")
			return nil
		}
	}

	releaseLock, err := acquireOpLock(opLockPath(defaultMetaPath))
	if err != nil {
		return err
	}
	defer releaseLock()

	var warnings []string

	// Stop and disable service
	if fileExists(serviceFilePath) {
		if err := runCommandTimeout(120*time.Second, "systemctl", "stop", serviceName); err != nil {
			// F-N-01-27: if the service is still running, deleting its
			// unit file and binaries leaves a live orphan process.
			// Abort before any destructive step instead of warning
			// and continuing.
			return fmt.Errorf("uninstall aborted, service could not be stopped (process may still be running): %w", err)
		}
		if err := runCommandTimeout(60*time.Second, "systemctl", "disable", serviceName); err != nil {
			warnings = append(warnings, fmt.Sprintf("disable service: %v", err))
		}
		if err := os.Remove(serviceFilePath); err != nil {
			warnings = append(warnings, fmt.Sprintf("remove service file: %v", err))
		}
		if err := runCommandTimeout(60*time.Second, "systemctl", "daemon-reload"); err != nil {
			warnings = append(warnings, fmt.Sprintf("daemon-reload: %v", err))
		}
	}

	// Remove binaries, symlinks, and upgrade leftovers (.bak rollback
	// copies and .new partial downloads — F-N-01-30).
	removePaths := []string{defaultBinaryPath, defaultCLIPath, defaultCLISymlink, legacyBinaryPath, legacyCLIPath, legacyCLISymlink,
		defaultBinaryPath + ".bak", defaultCLIPath + ".bak", legacyBinaryPath + ".bak", legacyCLIPath + ".bak",
		filepath.Join(filepath.Dir(defaultBinaryPath), ".snode.new"),
		filepath.Join(filepath.Dir(defaultCLIPath), ".sctl.new"),
	}
	for _, p := range removePaths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			warnings = append(warnings, fmt.Sprintf("remove %s: %v", p, err))
		}
	}

	if purge {
		if err := os.RemoveAll(defaultInstallRoot); err != nil {
			warnings = append(warnings, fmt.Sprintf("remove %s: %v", defaultInstallRoot, err))
		} else {
			fmt.Printf("Removed %s\n", defaultInstallRoot)
		}
	} else {
		// F-N-01-31: a stale meta would keep listing an uninstalled
		// instance set; failing to remove it is a warning, not silence.
		if err := os.Remove(defaultMetaPath); err != nil && !os.IsNotExist(err) {
			warnings = append(warnings, fmt.Sprintf("remove %s: %v", defaultMetaPath, err))
		}
		fmt.Printf("Config preserved under %s\n", defaultInstallRoot)
	}

	if len(warnings) > 0 {
		fmt.Println("Uninstall completed with warnings:")
		for _, w := range warnings {
			fmt.Printf("  - %s\n", w)
		}
		// F-N-01-32: partial failure must be visible to scripts via
		// the exit code, not just the text output.
		return fmt.Errorf("uninstall completed with %d warning(s)", len(warnings))
	}

	fmt.Println("Uninstall complete")
	return nil
}

func ensureRoot(cmd string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("%s requires root privileges; run with sudo", cmd)
	}
	return nil
}

func resolveDownloadURL(artifact, version string) string {
	if version == "latest" {
		return effectiveDownloadBase() + "/latest/download/" + artifact
	}
	return effectiveDownloadBase() + "/download/" + version + "/" + artifact
}

// maxDownloadBytes bounds a single artifact download so a hostile or
// broken source cannot fill the disk (F-N-01-34). Release binaries are
// tens of megabytes; 1 GiB is generous headroom.
const maxDownloadBytes = 1 << 30

func downloadFile(url, dest string) error {
	client := &http.Client{Timeout: 120 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	httpua.Apply(req)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	// Exclusive create with tight permissions: never adopt or follow
	// whatever already sits at the temp path (F-N-01-13), and never
	// leave a partial file behind on failure (F-N-01-16).
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(f, io.LimitReader(resp.Body, maxDownloadBytes+1))
	if copyErr == nil && written > maxDownloadBytes {
		copyErr = fmt.Errorf("download exceeds %d bytes", maxDownloadBytes)
	}
	closeErr := f.Close()
	if copyErr != nil {
		os.Remove(dest)
		return copyErr
	}
	if closeErr != nil {
		// F-N-01-35: a failed close can mean the data never landed.
		os.Remove(dest)
		return fmt.Errorf("close downloaded file: %w", closeErr)
	}
	return nil
}

// checksumsURL returns the URL of the SHA256SUMS manifest published in the
// same release as the artifacts themselves, so the expected digests always
// come from the same source as the binaries they describe.
func checksumsURL(version string) string {
	if version == "latest" {
		return effectiveDownloadBase() + "/latest/download/SHA256SUMS"
	}
	return effectiveDownloadBase() + "/download/" + version + "/SHA256SUMS"
}

// fetchExpectedSHA256 downloads the release SHA256SUMS manifest and returns
// the expected digest for artifact. It fails closed: a fetch error, a
// malformed manifest or a missing entry is an error, never a skip.
func fetchExpectedSHA256(artifact, version string) (string, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest(http.MethodGet, checksumsURL(version), nil)
	if err != nil {
		return "", fmt.Errorf("fetch checksums: %w", err)
	}
	httpua.Apply(req)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch checksums: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("fetch checksums: HTTP %d from %s", resp.StatusCode, checksumsURL(version))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read checksums: %w", err)
	}
	return parseSHA256SUMS(string(body), artifact)
}

// parseSHA256SUMS extracts the digest for artifact from sha256sum-format
// manifest text ("<hex>  <name>" or "<hex> *<name>" per line).
func parseSHA256SUMS(manifest, artifact string) (string, error) {
	for _, line := range strings.Split(manifest, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if strings.TrimPrefix(fields[1], "*") != artifact {
			continue
		}
		sum := strings.ToLower(fields[0])
		raw, err := hex.DecodeString(sum)
		if err != nil || len(raw) != sha256.Size {
			return "", fmt.Errorf("malformed sha256 for %s in checksums manifest", artifact)
		}
		return sum, nil
	}
	return "", fmt.Errorf("no sha256 entry for %s in checksums manifest", artifact)
}

// verifyFileSHA256 reports whether the file at path matches the expected
// hex digest, comparing in constant time.
func verifyFileSHA256(path, expected string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	want, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(expected)))
	if err != nil || len(want) != sha256.Size {
		return fmt.Errorf("invalid expected sha256 %q", expected)
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
		return fmt.Errorf("sha256 mismatch for %s", filepath.Base(path))
	}
	return nil
}

// downloadVerifiedFile downloads url to dest and verifies it against the
// SHA256SUMS manifest of the same release before returning. The downloaded
// file must never be executed or installed unless this returns nil; on any
// failure the unverified file is removed.
func downloadVerifiedFile(url, artifact, version, dest string) error {
	if err := downloadFile(url, dest); err != nil {
		os.Remove(dest)
		return err
	}
	expected, err := fetchExpectedSHA256(artifact, version)
	if err != nil {
		os.Remove(dest)
		return err
	}
	if err := verifyFileSHA256(dest, expected); err != nil {
		os.Remove(dest)
		return err
	}
	return nil
}

func cleanupFiles(a, b string, err error) error {
	for _, p := range []string{a, b} {
		// F-N-01-36: cleanup failures are reported, not swallowed.
		if rmErr := os.Remove(p); rmErr != nil && !os.IsNotExist(rmErr) {
			fmt.Fprintf(os.Stderr, "Warning: remove temp file %s: %v\n", p, rmErr)
		}
	}
	return err
}

func fileExists(path string) bool {
	// F-N-01-37: only a definitive "not exist" means absent; a
	// permission or transient stat error must not make callers skip
	// a file that is actually there.
	_, err := os.Stat(path)
	if err == nil {
		return true
	}
	return !os.IsNotExist(err)
}

// copyFile copies src to dst preserving the source's permission bits
// (F-N-01-24) via a temp file + rename so an interrupted copy never
// truncates an existing backup (F-N-01-38).
func copyFile(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, data, info.Mode().Perm())
}

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}

// runCommandTimeout is runCommand with a hard deadline, for
// non-interactive systemctl calls that must not hang an operation
// forever (F-N-01-39). Interactive paths (service logs -f) keep
// runCommand.
func runCommandTimeout(timeout time.Duration, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("%s %s: timed out after %s", name, strings.Join(args, " "), timeout)
		}
		return err
	}
	return nil
}

func parseOutput(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "--output" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], "--output=") {
			return strings.TrimPrefix(args[i], "--output=")
		}
	}
	return "text"
}

func parseRemoveNodeArgs(args []string) (string, int, error) {
	var panel string
	var nodeID int
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--panel", "-a", "--api":
			if i+1 >= len(args) {
				return "", 0, errors.New("missing value for --panel")
			}
			panel = args[i+1]
			i++
		case "--node-id", "-n":
			if i+1 >= len(args) {
				return "", 0, errors.New("missing value for --node-id")
			}
			var err error
			nodeID, err = parsePositiveInt(args[i+1], "node-id")
			if err != nil {
				return "", 0, err
			}
			i++
		default:
			return "", 0, fmt.Errorf("unknown remove-node arg: %s", args[i])
		}
	}
	if strings.TrimSpace(panel) == "" || nodeID <= 0 {
		return "", 0, errors.New("usage: sctl bind remove-node --panel URL --node-id ID")
	}
	return strings.TrimSpace(panel), nodeID, nil
}

func parseRemoveMachineArgs(args []string) (string, int, error) {
	var panel string
	var machineID int
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--panel", "-a", "--api":
			if i+1 >= len(args) {
				return "", 0, errors.New("missing value for --panel")
			}
			panel = args[i+1]
			i++
		case "--machine-id":
			if i+1 >= len(args) {
				return "", 0, errors.New("missing value for --machine-id")
			}
			var err error
			machineID, err = parsePositiveInt(args[i+1], "machine-id")
			if err != nil {
				return "", 0, err
			}
			i++
		default:
			return "", 0, fmt.Errorf("unknown remove-machine arg: %s", args[i])
		}
	}
	if strings.TrimSpace(panel) == "" || machineID <= 0 {
		return "", 0, errors.New("usage: sctl bind remove-machine --panel URL --machine-id ID")
	}
	return strings.TrimSpace(panel), machineID, nil
}

func parsePositiveInt(raw string, field string) (int, error) {
	// F-N-01-41: strict whole-string parse — Sscanf("%d") accepted
	// trailing garbage like "12abc" as 12.
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("invalid %s: %s", field, raw)
	}
	return value, nil
}

func removeBinding(panelURL string, nodeID int, machineID int, instanceID string) error {
	releaseLock, err := acquireOpLock(opLockPath(defaultMetaPath))
	if err != nil {
		return err
	}
	defer releaseLock()

	root, err := loadWritableRootConfig(defaultConfigPath)
	if err != nil {
		return err
	}
	instances := normalizeRootInstances(root)
	if len(instances) == 0 {
		return errors.New("no instances configured")
	}

	kept := make([]config.Config, 0, len(instances))
	removed := make([]config.Config, 0, 1)
	for _, inst := range instances {
		var matched bool
		if instanceID != "" {
			// Match by instance ID
			id, _ := inst.AutoInstanceID()
			matched = id == instanceID || inst.InstanceID == instanceID
		} else {
			// F-N-01-26: compare canonicalised URLs so a trailing
			// slash or scheme/host case difference in the operator's
			// input does not produce a false "binding not found".
			matched = normalizePanelURLForMatch(inst.Panel.URL) == normalizePanelURLForMatch(panelURL)
			if nodeID > 0 {
				matched = matched && !inst.IsMachineMode() && inst.Panel.NodeID == nodeID
			}
			if machineID > 0 {
				matched = matched && inst.IsMachineMode() && inst.Machine != nil && inst.Machine.MachineID == machineID
			}
		}
		if matched {
			removed = append(removed, inst)
			continue
		}
		kept = append(kept, inst)
	}
	if len(removed) == 0 {
		if instanceID != "" {
			return fmt.Errorf("binding not found: id=%s", instanceID)
		}
		if nodeID > 0 {
			return fmt.Errorf("binding not found: panel=%s node_id=%d", panelURL, nodeID)
		}
		return fmt.Errorf("binding not found: panel=%s machine_id=%d", panelURL, machineID)
	}
	restore := snapshotFiles(defaultConfigPath, defaultCredentialsPath, defaultMetaPath)
	if len(kept) == 0 {
		// Last binding removed — stop the service FIRST to prevent a
		// crash-loop, and treat a failed stop as fatal: previously
		// the stop error was discarded while "Service stopped." was
		// printed regardless (F-N-01-45).
		if err := runCommandTimeout(120*time.Second, "systemctl", "stop", serviceName); err != nil {
			return fmt.Errorf("stop service before removing last binding: %w", err)
		}
		// F-N-01-43: also clear the embedded legacy single-instance config;
		// otherwise writeRootConfig's legacy fallback would resurrect the
		// removed binding as the sole instance.
		root.Instances = nil
		root.Config = config.Config{}
		if err := writeRootConfig(defaultConfigPath, root); err != nil {
			restore()
			return err
		}
		if err := pruneCredentialKeys(defaultCredentialsPath, removed, kept); err != nil {
			restore()
			return err
		}
		if err := writeInstallMeta(defaultMetaPath, root); err != nil {
			restore()
			return err
		}
		fmt.Printf("removed %d binding(s)\n", len(removed))
		fmt.Println("All bindings removed. Service stopped.")
		fmt.Println("Use 'sctl bind add-node/add-machine' to add a new binding, or 'sctl uninstall' to fully uninstall.")
		return nil
	}

	root.Instances = kept
	// Preserve top-level shared settings (log, kernel, etc.) — instances inherit from these.
	if err := writeRootConfig(defaultConfigPath, root); err != nil {
		restore()
		return err
	}
	if err := pruneCredentialKeys(defaultCredentialsPath, removed, kept); err != nil {
		restore()
		return err
	}
	if err := writeInstallMeta(defaultMetaPath, root); err != nil {
		restore()
		return err
	}
	if err := runCommandTimeout(120*time.Second, "systemctl", "restart", serviceName); err != nil {
		return err
	}
	fmt.Printf("removed %d binding(s)\n", len(removed))
	return nil
}

// writeFileAtomic writes via a same-directory temp file + rename so a
// crash mid-write never leaves a truncated config/credentials file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// snapshotFiles captures the current bytes of the given files so a
// multi-file update can be rolled back when a later step fails
// (F-N-01-44/78). Missing files are recorded as absent.
func snapshotFiles(paths ...string) func() {
	type snap struct {
		path string
		data []byte
		ok   bool
	}
	snaps := make([]snap, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		snaps = append(snaps, snap{path: path, data: data, ok: err == nil})
	}
	return func() {
		for _, s := range snaps {
			if s.ok {
				_ = writeFileAtomic(s.path, s.data, 0o600)
			} else {
				_ = os.Remove(s.path)
			}
		}
	}
}

// knownRootConfigKeys / knownInstanceKeys list every YAML key that
// loadWritableRootConfig + writeRootConfig can faithfully round-trip.
// A config carrying any other key would silently lose data on rewrite
// (F-N-01-46), so loading it for writing is refused instead.
var knownRootConfigKeys = map[string]bool{
	"panel": true, "node": true, "kernel": true, "log3": true,
	"cert": true, "log": true, "runtime": true, "ws": true,
	"standalone": true, "health_port": true, "nodes": true,
	"machine": true, "instances": true,
}

var knownInstanceKeys = map[string]bool{
	"id": true, "panel": true, "node": true, "kernel": true,
	"log3": true, "cert": true, "log": true, "runtime": true,
	"ws": true, "standalone": true, "health_port": true,
	"nodes": true, "machine": true,
}

func validatePreservableConfigKeys(data []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil
	}
	rootNode := doc.Content[0]
	if rootNode.Kind != yaml.MappingNode {
		return errors.New("parse config: top level is not a mapping")
	}
	for i := 0; i+1 < len(rootNode.Content); i += 2 {
		key := rootNode.Content[i].Value
		if !knownRootConfigKeys[key] {
			return fmt.Errorf("config field %q is not preserved by sctl; refusing to rewrite config", key)
		}
		if key != "instances" {
			continue
		}
		seq := rootNode.Content[i+1]
		if seq.Kind != yaml.SequenceNode {
			continue
		}
		for _, item := range seq.Content {
			if item.Kind != yaml.MappingNode {
				continue
			}
			for j := 0; j+1 < len(item.Content); j += 2 {
				ikey := item.Content[j].Value
				if !knownInstanceKeys[ikey] {
					return fmt.Errorf("instance field %q is not preserved by sctl; refusing to rewrite config", ikey)
				}
			}
		}
	}
	return nil
}

func loadWritableRootConfig(path string) (*config.RootConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	if err := validatePreservableConfigKeys(data); err != nil {
		return nil, err
	}
	rc := &config.RootConfig{}
	if err := yaml.Unmarshal(data, rc); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if len(rc.Instances) == 0 {
		legacy := &config.Config{}
		if err := yaml.Unmarshal(data, legacy); err != nil {
			return nil, fmt.Errorf("parse legacy config: %w", err)
		}
		rc.Config = *legacy
	}
	return rc, nil
}

func normalizeRootInstances(root *config.RootConfig) []config.Config {
	if len(root.Instances) > 0 {
		return append([]config.Config(nil), root.Instances...)
	}
	// Only treat legacy single-config mode if the embedded Config is valid
	if root.Config.Panel.URL != "" {
		return []config.Config{root.Config}
	}
	return nil
}

func writeRootConfig(path string, root *config.RootConfig) error {
	instances := root.Instances
	if len(instances) == 0 && root.Config.Panel.URL != "" {
		instances = []config.Config{root.Config}
	}
	out := fileRootConfig{Instances: make([]fileInstance, 0, len(instances))}

	// Preserve top-level shared settings so instances can inherit them.
	p := &root.Config
	if p.Log.Level != "" || p.Log.Output != "" {
		out.Log = &fileLogConfig{Level: p.Log.Level, Output: p.Log.Output}
	}
	if p.Kernel.Type != "" || p.Kernel.ConfigDir != "" || p.Kernel.LogLevel != "" || p.Kernel.GeoDataDir != "" || p.Kernel.CustomConfig != "" || len(p.Kernel.CustomRoute) > 0 || len(p.Kernel.CustomOutbound) > 0 {
		out.Kernel = &fileKernelConfig{
			Type:         p.Kernel.Type,
			ConfigDir:    p.Kernel.ConfigDir,
			LogLevel:     p.Kernel.LogLevel,
			GeoDataDir:   p.Kernel.GeoDataDir,
			CustomConfig: p.Kernel.CustomConfig,
			CustomRoute:  p.Kernel.CustomRoute,
			CustomOut:    p.Kernel.CustomOutbound,
		}
	}
	if p.HealthPort != 0 {
		out.HealthPort = p.HealthPort
	}
	if p.Log3 != (config.Log3Config{}) {
		log3 := p.Log3
		out.Log3 = &log3
	}
	if p.Node.PushInterval != 0 || p.Node.PullInterval != 0 || p.Node.TrackInterval != 0 || p.Node.DeviceReportInterval != 0 {
		out.Node = &fileNodeConfig{
			PushInterval:         p.Node.PushInterval,
			PullInterval:         p.Node.PullInterval,
			TrackInterval:        p.Node.TrackInterval,
			DeviceReportInterval: p.Node.DeviceReportInterval,
		}
	}
	if p.Runtime.GoMemLimit != "" || p.Runtime.GoGCPercent != 0 {
		out.Runtime = &fileRuntimeConfig{GoMemLimit: p.Runtime.GoMemLimit, GoGCPercent: p.Runtime.GoGCPercent}
	}
	if p.WS.StatusInterval != 0 || p.WS.HandshakeTimeout != 0 || p.WS.BackoffInitial != 0 || p.WS.BackoffMax != 0 || p.WS.DiscoveryInterval != 0 {
		out.WS = &p.WS
	}
	if certConfigNonZero(p.Cert) {
		out.Cert = &p.Cert
	}
	if log3ConfigNonZero(p.Log3) {
		out.Log3 = &p.Log3
	}
	if p.Standalone != nil {
		out.Standalone = p.Standalone
	}

	for _, inst := range instances {
		fi := fileInstance{
			ID: inst.InstanceID,
			Panel: filePanelConfig{
				URL:      inst.Panel.URL,
				Token:    inst.Panel.Token,
				TokenEnv: inst.Panel.TokenEnv,
				NodeID:   inst.Panel.NodeID,
				NodeType: inst.Panel.NodeType,
			},
			Kernel: fileKernelConfig{
				Type:         inst.Kernel.Type,
				ConfigDir:    inst.Kernel.ConfigDir,
				LogLevel:     inst.Kernel.LogLevel,
				GeoDataDir:   inst.Kernel.GeoDataDir,
				CustomConfig: inst.Kernel.CustomConfig,
				CustomRoute:  inst.Kernel.CustomRoute,
				CustomOut:    inst.Kernel.CustomOutbound,
			},
			Log: fileLogConfig{
				Level:  inst.Log.Level,
				Output: inst.Log.Output,
			},
			HealthPort: inst.HealthPort,
		}
		// F-N-01-53: node intervals are preserved for machine-mode
		// instances too — the mode gate silently dropped them.
		if inst.Node.PushInterval != 0 || inst.Node.PullInterval != 0 || inst.Node.TrackInterval != 0 || inst.Node.DeviceReportInterval != 0 {
			fi.Node = &fileNodeConfig{
				PushInterval:         inst.Node.PushInterval,
				PullInterval:         inst.Node.PullInterval,
				TrackInterval:        inst.Node.TrackInterval,
				DeviceReportInterval: inst.Node.DeviceReportInterval,
			}
		}
		if inst.Runtime.GoMemLimit != "" || inst.Runtime.GoGCPercent != 0 {
			fi.Runtime = &fileRuntimeConfig{
				GoMemLimit:  inst.Runtime.GoMemLimit,
				GoGCPercent: inst.Runtime.GoGCPercent,
			}
		}
		if inst.Standalone != nil {
			// F-N-01-51: Standalone was declared but never populated;
			// bind/unbind rewrites erased standalone mode entirely.
			fi.Standalone = inst.Standalone
		}
		if inst.Log3 != (config.Log3Config{}) {
			log3 := inst.Log3
			fi.Log3 = &log3
		}
		if inst.IsMachineMode() && inst.Machine != nil {
			fi.Machine = &fileMachineConfig{
				MachineID:           inst.Machine.MachineID,
				Token:               inst.Machine.Token,
				TokenEnv:            inst.Machine.TokenEnv,
				DiagnosticsASNTable: inst.Machine.DiagnosticsASNTable,
			}
			fi.Panel.NodeID = 0
			fi.Panel.NodeType = ""
		}
		if certConfigNonZero(inst.Cert) {
			fi.Cert = &inst.Cert
		}
		if log3ConfigNonZero(inst.Log3) {
			fi.Log3 = &inst.Log3
		}
		if inst.Standalone != nil {
			fi.Standalone = inst.Standalone
		}
		if inst.WS.StatusInterval != 0 || inst.WS.HandshakeTimeout != 0 || inst.WS.BackoffInitial != 0 || inst.WS.BackoffMax != 0 || inst.WS.DiscoveryInterval != 0 {
			fi.WS = &inst.WS
		}
		if len(inst.Nodes) > 0 {
			fi.Nodes = inst.Nodes
		}
		out.Instances = append(out.Instances, fi)
	}
	data, err := yaml.Marshal(&out)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	// Write-back validation: the marshalled output must parse and must
	// still contain every instance we intended to write. Never replace
	// the live config with output that fails either check (F-N-01-46/75).
	var check config.RootConfig
	if err := yaml.Unmarshal(data, &check); err != nil {
		return fmt.Errorf("validate marshalled config: %w", err)
	}
	if got := len(normalizeRootInstances(&check)); got != len(instances) {
		return fmt.Errorf("validate marshalled config: instance count %d, want %d; refusing to write", got, len(instances))
	}
	return writeFileAtomicWithBackup(path, data, 0o600)
}

func certConfigNonZero(c config.CertConfig) bool {
	return c.AutoTLS || c.Domain != "" || c.Email != "" || c.CertFile != "" ||
		c.KeyFile != "" || c.CertDir != "" || c.HTTPPort != 0 ||
		c.CertMode != "" || c.DNSProvider != "" || len(c.DNSEnv) > 0 ||
		c.CertContent != "" || c.KeyContent != ""
}

func log3ConfigNonZero(c config.Log3Config) bool {
	return c.Disabled || c.DataDir != "" || c.PollEverySeconds != 0 ||
		c.BrowseLogExport || c.BrowseLogHits != nil
}

// writeFileAtomicWithBackup writes data to a temp file in the same
// directory, snapshots any existing target to <path>.bak, then renames
// the temp file over the target so a crash or failure can never leave
// a truncated or empty config behind.
func writeFileAtomicWithBackup(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".sctl-write-*")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if _, err := os.Stat(path); err == nil {
		existing, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read existing config for backup: %w", err)
		}
		if err := os.WriteFile(path+".bak", existing, perm); err != nil {
			return fmt.Errorf("backup existing config: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat config file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace config file: %w", err)
	}
	return nil
}

func pruneCredentialKeys(path string, removed []config.Config, kept ...[]config.Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read credentials: %w", err)
	}
	keptKeys := map[string]struct{}{}
	for _, group := range kept {
		for _, inst := range group {
			if env := strings.TrimSpace(inst.Panel.TokenEnv); env != "" {
				keptKeys[env] = struct{}{}
			}
			if inst.Machine != nil {
				if env := strings.TrimSpace(inst.Machine.TokenEnv); env != "" {
					keptKeys[env] = struct{}{}
				}
			}
		}
	}
	removeKeys := map[string]struct{}{}
	for _, inst := range removed {
		if env := strings.TrimSpace(inst.Panel.TokenEnv); env != "" {
			removeKeys[env] = struct{}{}
		}
		if inst.Machine != nil {
			if env := strings.TrimSpace(inst.Machine.TokenEnv); env != "" {
				removeKeys[env] = struct{}{}
			}
		}
	}
	for key := range removeKeys {
		if _, shared := keptKeys[key]; shared {
			// F-N-01-56: another live instance references the same
			// env key — removing it would strip that instance's
			// credential too.
			delete(removeKeys, key)
		}
	}
	lines := strings.Split(string(data), "\n")
	keptLines := make([]string, 0, len(lines))
	for _, line := range lines {
		// F-N-01-33/57: match keys the way an EnvironmentFile reader
		// sees them (export prefix, spaces) and keep every other
		// line — comments and blank lines included — untouched.
		if key, ok := envLineKey(line); ok {
			if _, drop := removeKeys[key]; drop {
				continue
			}
		}
		keptLines = append(keptLines, line)
	}
	output := strings.Join(keptLines, "\n")
	if output != "" && !strings.HasSuffix(output, "\n") {
		output += "\n"
	}
	return writeFileAtomic(path, []byte(output), 0o600)
}

func writeInstallMeta(path string, root *config.RootConfig) error {
	ver := "unknown"
	if meta, err := loadInstallMeta(path); err == nil && strings.TrimSpace(meta.Version) != "" {
		ver = meta.Version
	}
	return writeInstallMetaVersioned(path, root, ver, "")
}

func instanceMode(inst config.Config) string {
	if inst.IsMachineMode() {
		return "machine"
	}
	return "node"
}

func collectInstanceRows() ([]instanceRow, error) {
	rows, err := collectRowsFromMeta()
	if err == nil && len(rows) > 0 {
		// F-N-01-58: install-meta is a cache of the config, not a
		// source of truth. If it disagrees with the live config
		// (e.g. a meta write failed earlier), show the config.
		if cfgRows, cfgErr := collectRowsFromConfig(); cfgErr == nil && !sameRowIDs(rows, cfgRows) {
			return cfgRows, nil
		}
		return rows, nil
	}
	return collectRowsFromConfig()
}

func sameRowIDs(a, b []instanceRow) bool {
	if len(a) != len(b) {
		return false
	}
	ids := make(map[string]int, len(a))
	for _, r := range a {
		ids[r.ID]++
	}
	for _, r := range b {
		ids[r.ID]--
		if ids[r.ID] < 0 {
			return false
		}
	}
	return true
}

func collectRowsFromMeta() ([]instanceRow, error) {
	meta, err := loadInstallMetaCompat()
	if err != nil {
		return nil, err
	}
	serviceStatus := systemctlState()
	health := healthStatus()
	rows := make([]instanceRow, 0, len(meta.Instances))
	for _, inst := range meta.Instances {
		rows = append(rows, instanceRow{
			ID:      inst.ID,
			Mode:    inst.Mode,
			Panel:   inst.PanelURL,
			Target:  formatTarget(inst.NodeID, inst.MachineID),
			Service: serviceStatus,
			Health:  health,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}

func collectRowsFromConfig() ([]instanceRow, error) {
	root, err := config.LoadRoot(defaultConfigPath)
	if err != nil {
		return nil, err
	}
	instances, err := root.NormalizeInstances()
	if err != nil {
		return nil, err
	}
	serviceStatus := systemctlState()
	health := healthStatus()
	rows := make([]instanceRow, 0, len(instances))
	for _, inst := range instances {
		mode := "node"
		if inst.IsMachineMode() {
			mode = "machine"
		}
		rows = append(rows, instanceRow{
			ID:      inst.InstanceID,
			Mode:    mode,
			Panel:   inst.Panel.URL,
			Target:  formatTarget(intPtr(inst.Panel.NodeID), machineIDPtr(inst)),
			Service: serviceStatus,
			Health:  health,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}

func printRows(rows []instanceRow, output string) error {
	// F-N-01-60: never print a panel URL with embedded credentials.
	display := make([]instanceRow, len(rows))
	for i, r := range rows {
		display[i] = r
		display[i].Panel = redactPanelForDisplay(r.Panel)
	}
	rows = display
	if output == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tMODE\tPANEL\tTARGET\tSERVICE\tHEALTH")
	for _, row := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", row.ID, row.Mode, row.Panel, row.Target, row.Service, row.Health)
	}
	tw.Flush()
	_, err := fmt.Print(buf.String())
	return err
}

func systemctlState() string {
	cmd := exec.Command("systemctl", "is-active", serviceName)
	// F-N-01-61: stdout only — merging stderr into the output lets a
	// systemctl error message pose as the service state.
	out, err := cmd.Output()
	state := strings.TrimSpace(string(out))
	if state != "" {
		return state
	}
	if err != nil {
		return "unknown"
	}
	return state
}

// waitForHealthz polls the configured health endpoint until it answers
// 200 or the timeout elapses. When no health port is configured there is
// nothing to probe and it reports success.
func waitForHealthz(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		switch healthStatus() {
		case "ok", "disabled":
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
}

func healthStatus() string {
	return instanceAwareHealth()
}

func instanceAwareHealth() string {
	// Resolve the port exactly the way the node runtime does: the
	// FIRST normalised instance's health_port (F-N-01-62/87). The
	// config is read leniently — a config carrying keys the write
	// path cannot preserve must not make health report a false
	// "disabled" (NU-2 登记③).
	port := 0
	if root, err := loadRootConfigLenient(defaultConfigPath); err == nil {
		if p, err := effectiveHealthPort(root); err == nil {
			port = p
		}
	}
	if port == 0 {
		// Fall back to install-meta (written in config order).
		if meta, err := loadInstallMetaCompat(); err == nil && len(meta.Instances) > 0 {
			port = meta.Instances[0].HealthPort
		}
	}
	if port <= 0 {
		return "disabled"
	}
	return probeHealthz(port)
}

// probeHealthz queries the node's /healthz endpoint on port and
// returns "ok" only for the node's own JSON status document.
func probeHealthz(port int) string {
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "down"
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "down"
	}
	// F-N-01-64: a bare 200 from whatever happens to occupy the port
	// is not health — the node answers with a JSON status document.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "down"
	}
	var status struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &status); err != nil || status.Status != "ok" {
		return "down"
	}
	return "ok"
}

func formatTarget(nodeID *int, machineID *int) string {
	if nodeID != nil && *nodeID > 0 {
		return fmt.Sprintf("node_id=%d", *nodeID)
	}
	if machineID != nil && *machineID > 0 {
		return fmt.Sprintf("machine_id=%d", *machineID)
	}
	return ""
}

func intPtr(v int) *int {
	if v <= 0 {
		return nil
	}
	vv := v
	return &vv
}

func latestInstanceID(instances []*config.Config) (string, error) {
	if len(instances) == 0 {
		return "", nil
	}
	// F-N-01-38: an ID computation failure must surface, not turn
	// into an empty id written to meta.
	return instances[len(instances)-1].AutoInstanceID()
}

func regenerateServiceFile() error {
	unit := fmt.Sprintf(`[Unit]
Description=Node Backend
Documentation=https://github.com/ziruiya/xboard-node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
EnvironmentFile=-%s
ExecStart=%s -c %s
Restart=always
RestartSec=5
LimitNOFILE=1048576
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`, defaultInstallRoot, defaultCredentialsPath, defaultBinaryPath, defaultConfigPath)
	return os.WriteFile(serviceFilePath, []byte(unit), 0o644)
}

func machineIDPtr(cfg *config.Config) *int {
	if cfg.Machine == nil || cfg.Machine.MachineID <= 0 {
		return nil
	}
	vv := cfg.Machine.MachineID
	return &vv
}

// ── config subcommand ─────────────────────────────────────────────────

func runConfig(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: sctl config <init|health-port>")
	}
	switch args[0] {
	case "init":
		return runConfigInit(args[1:])
	case "health-port":
		return runConfigHealthPort(args[1:])
	default:
		return fmt.Errorf("unknown config command: %s", args[0])
	}
}

// runConfigInit generates/merges an instance into config.yml, writes
// credentials.env and install-meta.json. It replaces the Python PY_INST,
// PY_CFG, PY_ENV, and PY_META heredoc blocks in install.sh.
//
// Output (stdout, one per line):
//
//	INSTANCE_ID=<generated-id>
//	ENV_KEY=<credential-env-var-name>
func runConfigInit(args []string) error {
	var (
		configIn       string
		configOut      string
		credentialsIn  string
		credentialsOut string
		metaPath       string
		mode           string
		panelURL       string
		nodeID         int
		nodeType       string
		machineID      int
		kernelType     string
		healthPort     int
		gomemlimit     string
		gogc           int
		installRoot    string
		token          string
		releaseVersion string
	)

	tokenFromArgv := false
	for i := 0; i < len(args); i++ {
		// F-N-01-70: a flag without a value, or an unknown flag, is
		// an operator error — never something to skip silently.
		if i+1 >= len(args) {
			return fmt.Errorf("missing value for %s", args[i])
		}
		switch args[i] {
		case "--config":
			i++
			configIn = args[i]
		case "--output":
			i++
			configOut = args[i]
		case "--credentials-in":
			i++
			credentialsIn = args[i]
		case "--credentials-out":
			i++
			credentialsOut = args[i]
		case "--meta":
			i++
			metaPath = args[i]
		case "--mode":
			i++
			mode = args[i]
		case "--panel-url":
			i++
			panelURL = args[i]
		case "--node-id":
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return fmt.Errorf("invalid --node-id: %w", err)
			}
			nodeID = v
		case "--node-type":
			i++
			nodeType = args[i]
		case "--machine-id":
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return fmt.Errorf("invalid --machine-id: %w", err)
			}
			machineID = v
		case "--kernel":
			i++
			kernelType = args[i]
		case "--health-port":
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return fmt.Errorf("invalid --health-port: %w", err)
			}
			healthPort = v
		case "--gomemlimit":
			i++
			gomemlimit = args[i]
		case "--gogc":
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return fmt.Errorf("invalid --gogc: %w", err)
			}
			gogc = v
		case "--install-root":
			i++
			installRoot = args[i]
		case "--token":
			i++
			token = args[i]
			tokenFromArgv = true
		case "--version":
			i++
			releaseVersion = args[i]
		default:
			return fmt.Errorf("unknown config init arg: %s", args[i])
		}
	}

	if token == "" {
		// Prefer the environment so installers do not have to expose the
		// token in the process argument list (/proc/<pid>/cmdline).
		token = os.Getenv("SCTL_TOKEN")
		if token == "" {
			token = os.Getenv("XBCTL_TOKEN")
		}
	}
	// F-N-01-71: mode must be exactly node or machine — any other
	// value used to fall through to node handling with the id checks
	// skipped, writing node_id=0 instances.
	if mode != "node" && mode != "machine" {
		return fmt.Errorf("--mode must be node or machine, got %q", mode)
	}
	if panelURL == "" {
		return errors.New("--panel-url is required")
	}
	// F-N-01-72: validate the values that otherwise only fail at
	// service start, after the config is already on disk.
	if u, err := url.Parse(panelURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid --panel-url %q: want an http(s) URL with a host", panelURL)
	}
	if kernelType != "" && kernelType != "singbox" && kernelType != "xray" {
		return fmt.Errorf("invalid --kernel %q: want singbox or xray", kernelType)
	}
	if healthPort < 0 || healthPort > 65535 {
		return fmt.Errorf("invalid --health-port %d: want 0-65535", healthPort)
	}
	if mode == "node" && nodeID <= 0 {
		return errors.New("--node-id is required for node mode")
	}
	if mode == "machine" && machineID <= 0 {
		return errors.New("--machine-id is required for machine mode")
	}
	if tokenFromArgv {
		// F-N-01-7: argv tokens are visible in shell history and
		// process listings; the env route exists for a reason.
		fmt.Fprintln(os.Stderr, "warning: --token on the command line is visible in shell history and process listings; prefer the SCTL_TOKEN environment variable")
	}
	if token == "" {
		// F-N-01-79: an env key would be generated and referenced by
		// the config while no credential is ever written — fail fast
		// instead of installing a binding that can never authenticate.
		return errors.New("--token is required")
	}

	// Build the new instance.
	inst := config.Config{
		Panel: config.PanelConfig{URL: panelURL},
		Kernel: config.KernelConfig{
			Type:     kernelType,
			LogLevel: "warn",
		},
		Log:        config.LogConfig{Level: "info", Output: "stdout"},
		HealthPort: healthPort,
	}

	if mode == "machine" {
		inst.Machine = &config.MachineConfig{MachineID: machineID}
	} else {
		inst.Panel.NodeID = nodeID
		if nodeType != "" {
			inst.Panel.NodeType = nodeType
		}
	}

	// Generate deterministic instance ID.
	instanceID, err := inst.AutoInstanceID()
	if err != nil {
		return fmt.Errorf("generate instance ID: %w", err)
	}
	inst.InstanceID = instanceID

	if installRoot == "" {
		installRoot = "/etc/snode"
	}
	inst.Kernel.ConfigDir = filepath.Join(installRoot, "instances", instanceID)

	// Build credential env key.
	envKey := "INSTANCE_" + strings.ToUpper(strings.ReplaceAll(instanceID, "-", "_"))
	if mode == "machine" {
		envKey += "_MACHINE_TOKEN"
		inst.Machine.TokenEnv = envKey
	} else {
		envKey += "_API_KEY"
		inst.Panel.TokenEnv = envKey
	}

	if gomemlimit != "" {
		inst.Runtime.GoMemLimit = gomemlimit
	}
	if gogc > 0 {
		inst.Runtime.GoGCPercent = gogc
	}

	// Serialise against concurrent bind/unbind/upgrade operations
	// for the whole read-modify-write cycle (F-N-01-42).
	lockAnchor := configOut
	if lockAnchor == "" {
		lockAnchor = configIn
	}
	if lockAnchor == "" {
		lockAnchor = defaultConfigPath
	}
	releaseLock, err := acquireOpLock(opLockPath(lockAnchor))
	if err != nil {
		return err
	}
	defer releaseLock()

	// Load existing config (if any). F-N-01-75: a load failure for an
	// existing file (corrupt content, permission error, unpreservable
	// fields) must abort — only a genuinely missing file may start
	// from an empty config. Continuing with an empty config here would
	// let the write below silently erase every existing binding.
	root := &config.RootConfig{}
	hasExisting := false
	if configIn != "" {
		loaded, loadErr := loadWritableRootConfig(configIn)
		switch {
		case loadErr == nil:
			root = loaded
			hasExisting = len(root.Instances) > 0 || root.Config.Panel.URL != "" || root.Config.Kernel.Type != ""
		case errors.Is(loadErr, fs.ErrNotExist):
			// Fresh install: no existing config to preserve.
		default:
			return fmt.Errorf("load existing config %s: %w", configIn, loadErr)
		}
	}

	// Normalise existing instance IDs so dedup works correctly.
	var instances []config.Config
	if hasExisting {
		instances = normalizeRootInstances(root)
		seen := make(map[string]bool)
		deduped := make([]config.Config, 0, len(instances))
		for _, existing := range instances {
			autoID, idErr := existing.AutoInstanceID()
			if idErr == nil && autoID != "" {
				if existing.InstanceID != "" && existing.InstanceID != autoID {
					// F-N-01-47/76: hand-written ids are recomputed;
					// say so instead of silently rewriting them.
					fmt.Fprintf(os.Stderr, "warning: instance id %q recomputed as %q\n", existing.InstanceID, autoID)
				}
				existing.InstanceID = autoID
			}
			id := existing.InstanceID
			if id != "" && seen[id] {
				fmt.Fprintf(os.Stderr, "warning: duplicate instance id %q dropped during merge\n", id)
				continue
			}
			if id != "" {
				seen[id] = true
			}
			deduped = append(deduped, existing)
		}
		instances = deduped
	}

	// Merge: replace if same ID exists, otherwise append.
	replaced := false
	for i, existing := range instances {
		if existing.InstanceID == instanceID {
			// F-N-01-77: the fresh instance only carries the flags
			// passed this time; keep the stored cert/ws/nodes/runtime/
			// standalone/kernel-custom fields it does not mention.
			preserveInstanceFields(&inst, existing)
			instances[i] = inst
			replaced = true
			break
		}
	}
	if !replaced {
		instances = append(instances, inst)
	}
	root.Instances = instances

	// Write config.
	if configOut == "" {
		configOut = configIn
	}
	if configOut == "" {
		return errors.New("--output (or --config) is required")
	}
	// F-N-01-44/78: config, credentials and meta are one logical
	// update — snapshot all three and roll back if any write fails,
	// instead of leaving a half-applied binding on disk.
	snapPaths := []string{configOut}
	if credentialsOut != "" {
		snapPaths = append(snapPaths, credentialsOut)
	}
	if metaPath != "" {
		snapPaths = append(snapPaths, metaPath)
	}
	restore := snapshotFiles(snapPaths...)
	if err := writeRootConfig(configOut, root); err != nil {
		restore()
		return err
	}

	// Write credentials.
	if token != "" && credentialsOut != "" {
		if err := mergeCredentials(credentialsIn, credentialsOut, envKey, token); err != nil {
			restore()
			return err
		}
	}

	// Write install-meta.json.
	if metaPath != "" {
		if err := writeInstallMetaVersioned(metaPath, root, releaseVersion, instanceID); err != nil {
			restore()
			return err
		}
	}

	// Output for bash capture.
	fmt.Printf("INSTANCE_ID=%s\n", instanceID)
	fmt.Printf("ENV_KEY=%s\n", envKey)
	return nil
}

// preserveInstanceFields fills zero-valued fields of next from the
// stored instance prev (F-N-01-77): re-binding an existing instance must
// not reset configuration the operator did not pass this time.
func preserveInstanceFields(next *config.Config, prev config.Config) {
	if next.Cert.CertMode == "" && next.Cert.Domain == "" && next.Cert.CertFile == "" && next.Cert.KeyFile == "" && next.Cert.CertContent == "" && next.Cert.KeyContent == "" && !next.Cert.AutoTLS && len(next.Cert.DNSEnv) == 0 {
		next.Cert = prev.Cert
	}
	if next.WS == (config.WSConfig{}) {
		next.WS = prev.WS
	}
	if len(next.Nodes) == 0 {
		next.Nodes = prev.Nodes
	}
	if next.Runtime == (config.RuntimeConfig{}) {
		next.Runtime = prev.Runtime
	}
	if next.Standalone == nil {
		next.Standalone = prev.Standalone
	}
	if next.Log3 == (config.Log3Config{}) {
		next.Log3 = prev.Log3
	}
	if next.Kernel.CustomConfig == "" {
		next.Kernel.CustomConfig = prev.Kernel.CustomConfig
	}
	if len(next.Kernel.CustomRoute) == 0 {
		next.Kernel.CustomRoute = prev.Kernel.CustomRoute
	}
	if len(next.Kernel.CustomOutbound) == 0 {
		next.Kernel.CustomOutbound = prev.Kernel.CustomOutbound
	}
	if next.Kernel.GeoDataDir == "" {
		next.Kernel.GeoDataDir = prev.Kernel.GeoDataDir
	}
	if next.Machine != nil && prev.Machine != nil && next.Machine.DiagnosticsASNTable == "" {
		next.Machine.DiagnosticsASNTable = prev.Machine.DiagnosticsASNTable
	}
}

// mergeCredentials adds or replaces one key in a credentials.env
// file, preserving every other line (comments, ordering, unrelated
// keys) exactly as found.
func mergeCredentials(srcPath, dstPath, key, value string) error {
	// F-N-01-82: a value containing a newline would inject extra
	// variables into the env file.
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("credential value for %s contains a newline", key)
	}
	var lines []string
	if srcPath != "" {
		data, err := os.ReadFile(srcPath)
		switch {
		case err == nil:
			lines = strings.Split(string(data), "\n")
		case os.IsNotExist(err):
			// Fresh credentials file.
		default:
			// F-N-01-80: a read failure must never be treated as an
			// empty file — writing then would erase every other
			// instance's credential.
			return fmt.Errorf("read credentials %s: %w", srcPath, err)
		}
	}
	replaced := false
	for i, line := range lines {
		if k, ok := envLineKey(line); ok && k == key {
			lines[i] = key + "=" + value
			replaced = true
		}
	}
	out := strings.Join(lines, "\n")
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if !replaced {
		out += key + "=" + value + "\n"
	}
	return writeFileAtomic(dstPath, []byte(out), 0o600)
}

// writeInstallMetaVersioned writes install-meta.json with an explicit
// version and latest-instance-ID. When latestID is empty, the last
// instance in the config is used (backward compat with writeInstallMeta).
func writeInstallMetaVersioned(path string, root *config.RootConfig, ver, latestID string) error {
	if ver == "" {
		// F-N-01-83: an unversioned write must not clobber a known
		// version with "unknown" — keep the recorded one.
		if existing, err := loadInstallMeta(path); err == nil && strings.TrimSpace(existing.Version) != "" {
			ver = existing.Version
		} else {
			ver = "unknown"
		}
	}
	instances := normalizeRootInstances(root)
	items := make([]instanceSummary, 0, len(instances))
	callerSuppliedLatest := latestID != ""
	for _, inst := range instances {
		id, err := inst.AutoInstanceID()
		if err != nil {
			return err
		}
		if !callerSuppliedLatest {
			// F-N-01-84: keep assigning so the LAST instance wins,
			// as documented — the first assignment used to stick.
			latestID = id
		}
		item := instanceSummary{
			ID:         id,
			PanelURL:   inst.Panel.URL,
			Mode:       instanceMode(inst),
			NodeID:     intPtr(inst.Panel.NodeID),
			MachineID:  machineIDPtr(&inst),
			HealthPort: inst.HealthPort,
		}
		if item.Mode == "machine" {
			item.NodeID = nil
		}
		items = append(items, item)
	}
	meta := installMeta{
		ConfigMode:       "instances",
		Version:          ver,
		LatestInstanceID: latestID,
		InstanceCount:    len(items),
		Instances:        items,
		UpdatedAt:        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal install meta: %w", err)
	}
	data = append(data, '\n')
	// F-N-01-53/85: install-meta carries every panel URL and instance
	// id; it gets the same 0600 + atomic treatment as the config and
	// credentials files, not a world-readable direct write.
	return writeFileAtomic(path, data, 0o600)
}

// runConfigHealthPort reads health_port from an existing config file and
// prints it to stdout. Exits silently if the file does not exist or has
// no health_port.
func runConfigHealthPort(args []string) error {
	cfgPath := defaultConfigPath
	for i := 0; i < len(args); i++ {
		if args[i] == "--config" && i+1 < len(args) {
			i++
			cfgPath = args[i]
		}
	}
	root, err := loadRootConfigLenient(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // file not found → no health port
		}
		// F-N-01-86: a corrupt config is not the same as no config —
		// say so (install.sh discards stderr and falls back to grep,
		// interactive callers get the real reason).
		return fmt.Errorf("read config %s: %w", cfgPath, err)
	}
	// F-N-01-87: report the port the runtime actually binds — the
	// first instance's — not the first positive port found anywhere.
	port, err := effectiveHealthPort(root)
	if err != nil {
		return err
	}
	if port > 0 {
		fmt.Println(port)
	}
	return nil
}

// ── Legacy install migration (FP-N-27 / FP-N-08-09 tail) ──────────

// migrateLegacyInstallFiles moves a pre-rename install tree to the
// neutral layout using the package-level install paths.
func migrateLegacyInstallFiles() error {
	return migrateLegacyInstallFilesAt(legacyInstallRoot, defaultInstallRoot,
		[]string{legacyBinaryPath, legacyCLIPath, legacyCLISymlink},
		legacyServiceFilePath, serviceFilePath, defaultBinaryPath, defaultCLIPath)
}

// migrateLegacyInstallFilesAt is the testable core: the legacy config
// root is renamed to the new root when the new root does not exist
// yet; when both exist, files missing at the destination are moved
// over (never overwriting new-layout state) and the legacy tree is
// removed. Legacy binaries and the legacy service unit file are
// removed (their replacements are written by upgrade/install).
func migrateLegacyInstallFilesAt(legacyRoot, newRoot string, legacyBins []string, legacyUnit, newUnit, newBinary, newCLI string) error {
	if legacyRoot == newRoot {
		return nil
	}
	if _, err := os.Stat(legacyRoot); err == nil {
		if _, err := os.Stat(newRoot); os.IsNotExist(err) {
			if err := os.Rename(legacyRoot, newRoot); err != nil {
				return fmt.Errorf("migrate legacy install root: %w", err)
			}
		} else {
			err := filepath.Walk(legacyRoot, func(path string, info fs.FileInfo, err error) error {
				if err != nil {
					return err
				}
				rel, err := filepath.Rel(legacyRoot, path)
				if err != nil {
					return err
				}
				dst := filepath.Join(newRoot, rel)
				if info.IsDir() {
					return os.MkdirAll(dst, info.Mode().Perm())
				}
				if _, err := os.Stat(dst); err == nil {
					return nil // never overwrite new-layout state
				}
				if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
					return err
				}
				return os.Rename(path, dst)
			})
			if err != nil {
				return fmt.Errorf("merge legacy install root: %w", err)
			}
			if err := os.RemoveAll(legacyRoot); err != nil {
				return fmt.Errorf("remove legacy install root: %w", err)
			}
		}
	}
	for _, legacyBin := range legacyBins {
		if legacyBin != newBinary && legacyBin != newCLI {
			_ = os.Remove(legacyBin)
		}
	}
	if legacyUnit != newUnit {
		_ = os.Remove(legacyUnit)
	}
	return nil
}

// migrateLegacyService stops/disables the pre-rename systemd unit
// (best effort) before migrateLegacyInstallFiles removes its file.
func migrateLegacyService() {
	if !fileExists(legacyServiceFilePath) {
		return
	}
	_ = runCommand("systemctl", "stop", legacyServiceName)
	_ = runCommand("systemctl", "disable", legacyServiceName)
}

// migrateLegacyInstallIfPresent runs the full legacy migration when
// any trace of a pre-rename install exists.
func migrateLegacyInstallIfPresent() error {
	if _, err := os.Stat(legacyInstallRoot); err != nil && !fileExists(legacyServiceFilePath) && !fileExists(legacyBinaryPath) {
		return nil
	}
	migrateLegacyService()
	return migrateLegacyInstallFiles()
}

// loadInstallMetaCompat reads install meta from the new path,
// falling back to the legacy path so old meta fields stay readable
// before migration has run.
func loadInstallMetaCompat() (*installMeta, error) {
	if meta, err := loadInstallMeta(defaultMetaPath); err == nil {
		return meta, nil
	}
	return loadInstallMeta(legacyMetaPath)
}
