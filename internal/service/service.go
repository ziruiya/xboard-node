package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/ziruiya/xboard-node/internal/cert"
	"github.com/ziruiya/xboard-node/internal/cert/dnsproviders"
	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/controlplane"
	"github.com/ziruiya/xboard-node/internal/diagnostics"
	"github.com/ziruiya/xboard-node/internal/health"
	"github.com/ziruiya/xboard-node/internal/jitter"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/kernel/singbox"
	"github.com/ziruiya/xboard-node/internal/kernel/xray"
	"github.com/ziruiya/xboard-node/internal/limiter"
	log3pkg "github.com/ziruiya/xboard-node/internal/log3"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/monitor"
	"github.com/ziruiya/xboard-node/internal/nlog"
	"github.com/ziruiya/xboard-node/internal/tracker"
)

type Service struct {
	cfg            *config.Config
	source         controlplane.Source
	sink           controlplane.Sink
	kernel         kernel.Kernel
	diag           *diagnostics.Collector
	healthReg      *health.Registry
	tracker        *tracker.Tracker
	limiter        *limiter.Limiter
	speedTracker   *limiter.SpeedTracker
	cert           certificateManager
	destlog        *log3pkg.Aggregator
	destRing       *log3pkg.Ring
	freezeClient   *log3pkg.FreezeClient
	browseExporter *log3pkg.BrowseExporter
	destlogStop    chan struct{}

	lastConfig *model.NodeSpec
	lastUsers  []model.UserSpec

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	// appliedState tracks the configuration and users that are currently
	// successfully running in the kernel. appliedMu guards it: the
	// AUTOHEAL collector reads it from its own goroutine (M-13 race fix).
	appliedMu    sync.RWMutex
	appliedState struct {
		Config *model.NodeSpec
		Users  []model.UserSpec
	}

	pushInterval int // seconds
	pullInterval int // seconds

	lastUserHash     string // hash of user list for change detection
	configNeedsApply bool
	lastConfigHash   string     // hash of full config for change detection
	pullBackoff      apiBackoff // backoff for panel pull failures
	pushBackoff      apiBackoff // backoff for panel push failures

	// N1-12 UDP-1 (E): config-apply debounce state (see reload_sched.go).
	// debounceWindow is zero in tests (applies are immediate) and set to
	// reloadDebounceWindow by newService in production.
	debounceWindow time.Duration
	applyMu        sync.Mutex
	pendingApply   *pendingConfigApply
	applyTimer     *time.Timer
	// debouncedApplyCh delivers a fired debounced apply back to the
	// event loop (runEvents), which is the only goroutine allowed to
	// execute it (F1: the debounce timer must never run applyConfigNow
	// itself — service apply state is event-loop-owned, unsynchronized).
	debouncedApplyCh chan *pendingConfigApply
	// applyEpoch is the config-intent generation (LOG-1-R1 M-01),
	// guarded by applyMu. It advances on every store, cancel and
	// superseding apply; a fired debounced snapshot is executed only
	// while its epoch is still current.
	applyEpoch             uint64
	lastTLSHash            string // TLS material hash at the last successful apply
	reloadSkippedUnchanged atomic.Uint64
	reloadCoalesced        atomic.Uint64
	reloadSecurityBypass   atomic.Uint64
	reloadStaleDropped     atomic.Uint64

	// pushDone is owned by the event loop. The sender closes it after committing its result.
	pushDone   chan struct{}
	pullActive atomic.Bool
	// pullResults delivers async pullViaAPI results back to the main goroutine.
	pullResults chan pullResult

	wsClient             controlplane.PushClient        // Push client (nil if push is not enabled)
	wsEvents             chan controlplane.Event        // receives data events from push transport
	wsStatusCh           chan controlplane.StatusChange // receives push connectivity notifications
	wsDone               chan struct{}
	wsCancel             context.CancelFunc // cancels the WS client goroutine
	wsDisconnectAt       time.Time          // when WS last disconnected (zero if connected)
	wsResyncPending      bool
	configFullSyncNeeded bool
	userFullSyncNeeded   bool
	// Local WS observations are ordered independently for each resource.
	resyncRevision                              uint64
	appliedConfigRevision, appliedUserRevision  *uint64
	wsSession, wsConfigBaseline, wsUserBaseline uint64
	configRevision                              uint64
	userRevision                                uint64
	polledConfigRevision                        uint64
	polledUserRevision                          uint64
	machineMailbox                              *controlplane.NodeMailbox
	machineMailboxCh                            <-chan struct{}

	// metricsMu: lastUsers, lastConfig, wsClient, wsDisconnectAt (buildMetrics vs main loop).
	metricsMu sync.RWMutex
}

type certificateManager interface {
	Start(context.Context) error
	Stop()
	Reconfigure(context.Context, config.CertConfig) (bool, error)
	HasCert() bool
	TLSCert() kernel.TLSCert
	PendingRenewal() uint64
	ConfirmRenewal(uint64)
}

// pullResult carries the outcome of an async pullViaAPI back to the main goroutine.
type pullResult struct {
	commit                                       func(bool, bool)
	commitConfig, commitUsers                    func(bool)
	configETag, userETag                         *string
	configRevision, userRevision, resyncRevision uint64
	failed                                       bool
	config                                       *model.NodeSpec
	users                                        []model.UserSpec
	panelConfigRevision, panelUserRevision       *uint64
	wsSession                                    uint64
	configHash                                   string
	userHash                                     string
}

// apiBackoff implements simple exponential backoff for API failures.
type apiBackoff struct {
	mu            sync.Mutex
	skipRemaining int
}

func (b *apiBackoff) shouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining > 0 {
		b.skipRemaining--
		return true
	}
	return false
}

func (b *apiBackoff) onSuccess() {
	b.mu.Lock()
	b.skipRemaining = 0
	b.mu.Unlock()
}

func (b *apiBackoff) onFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	// FP-N-18: nominal count doubles 1,2,4,8 (shared jitter helper);
	// the actual skip is full-jittered uniform in [1, nominal].
	nominal := 1
	if b.skipRemaining > 0 {
		nominal = min(b.skipRemaining*2, 8)
	}
	b.skipRemaining = jitter.FullCount(nominal)
}

func New(cfg *config.Config) *Service {
	var cp controlplane.ControlPlane
	if cfg.IsStandalone() {
		cp = controlplane.NewLocalControlPlane(cfg)
	} else {
		cp = controlplane.NewPanelControlPlane(cfg.Panel, cfg.WS, cfg.Kernel)
	}
	return newService(cfg, cp)
}

// NewWithControlPlane creates a Service with an externally-provided
// ControlPlane. Used by the machine orchestrator to inject a
// MachinePanelControlPlane with WS mux routing.
func NewWithControlPlane(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	return newService(cfg, cp)
}

func newService(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	certMgr := cert.NewManager(cfg.Cert)

	var k kernel.Kernel
	switch cfg.Kernel.Type {
	case "singbox":
		k = singbox.New(cfg.Kernel)
	case "xray":
		k = xray.New(cfg.Kernel)
	default:
		nlog.Core().Warn("unsupported kernel type, defaulting to sing-box", "type", cfg.Kernel.Type)
		k = singbox.New(cfg.Kernel)
	}

	var destAgg *log3pkg.Aggregator
	var destRing *log3pkg.Ring
	if sb, ok := k.(*singbox.SingBox); ok {
		disabled := cfg.Log3.Disabled || cfg.Panel.MachineID <= 0 || cfg.Panel.Token == ""
		sb.ConfigureLog3(disabled, cfg.Log3.DataDir, cfg.Panel.MachineID, cfg.Panel.Token, cfg.Panel.NodeID)
		destAgg, destRing = sb.Destlog()
	}

	l := limiter.New()
	st := limiter.NewSpeedTracker(l)

	s := &Service{
		cfg:              cfg,
		source:           cp,
		sink:             cp,
		kernel:           k,
		tracker:          tracker.New(),
		limiter:          l,
		speedTracker:     st,
		cert:             certMgr,
		destlog:          destAgg,
		destRing:         destRing,
		wsEvents:         make(chan controlplane.Event, 16),
		wsStatusCh:       make(chan controlplane.StatusChange, 4),
		pullResults:      make(chan pullResult, 1),
		debouncedApplyCh: make(chan *pendingConfigApply, 1),
		debounceWindow:   reloadDebounceWindow,
		destlogStop:      make(chan struct{}),
	}
	if destRing != nil && cfg.Panel.MachineID > 0 && cfg.Panel.Token != "" && !cfg.Log3.Disabled {
		s.freezeClient = log3pkg.NewFreezeClient(cfg.Panel.URL, cfg.Panel.Token, cfg.Panel.MachineID, cfg.Panel.NodeID, 1, destRing)
		poll := cfg.Log3.PollEverySeconds
		if poll <= 0 {
			poll = 30
		}
		s.freezeClient.SetPollInterval(time.Duration(poll) * time.Second)
		s.freezeClient.Start(context.Background())
		if cfg.Log3.BrowseLogExport && destAgg != nil {
			hits := true
			if cfg.Log3.BrowseLogHits != nil {
				hits = *cfg.Log3.BrowseLogHits
			}
			s.browseExporter = log3pkg.NewBrowseExporter(cfg.Panel.URL, cfg.Panel.Token, cfg.Panel.MachineID, cfg.Panel.NodeID, destRing, destAgg, hits)
			s.browseExporter.Start(context.Background())
		}
		go func() {
			t := time.NewTicker(5 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					if s.destlog != nil {
						_ = s.destlog.Flush()
					}
				case <-s.destlogStop:
					return
				}
			}
		}()
	}

	// SB-TA-010: persist the unacknowledged traffic batch so a
	// restart resends it with its original ID instead of losing the
	// last window. Machine-mode config dirs are already per-node;
	// standalone multi-node layouts can share one dir, so the file
	// name carries the node ID when known.
	if dir := cfg.Kernel.ConfigDir; dir != "" {
		name := "traffic-batch.json"
		if cfg.Panel.NodeID > 0 {
			name = fmt.Sprintf("traffic-batch-%d.json", cfg.Panel.NodeID)
		}
		s.tracker.EnablePersistence(filepath.Join(dir, name))
	}
	return s
}

func (s *Service) SetDiagnostics(collector *diagnostics.Collector) {
	if kernel, ok := s.kernel.(*singbox.SingBox); ok {
		s.diag = collector
		kernel.SetDiagnostics(collector)
	}
}

func (s *Service) updateDiagnosticsGeneration() {
	if s.diag != nil {
		s.diag.SetGeneration(s.appliedConfigRevision)
	}
}

// SetHealthRegistry attaches the machine-level SB-AUTOHEAL H0 health
// registry (report-only; see internal/health).
func (s *Service) SetHealthRegistry(reg *health.Registry) {
	s.healthReg = reg
}

// HealthInfo snapshots this node's instance for the AUTOHEAL collector,
// built from the currently APPLIED config (never the desired one).
func (s *Service) HealthInfo() (health.InstanceInfo, bool) {
	s.appliedMu.RLock()
	cfg := s.appliedState.Config
	s.appliedMu.RUnlock()
	if cfg == nil {
		return health.InstanceInfo{NodeID: s.cfg.Panel.NodeID, ConfigApplied: false}, true
	}
	host := cfg.ListenIP
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	proto := strings.ToLower(cfg.Protocol)
	udp := proto == "hysteria" || proto == "hysteria2" || proto == "tuic"
	tlsInbound := cfg.AutoTLS || cfg.CertConfig != nil || cfg.TLS > 0 ||
		proto == "anytls" || proto == "trojan"
	return health.InstanceInfo{
		NodeID: s.cfg.Panel.NodeID,
		// ConfigApplied only states the kernel accepted this config.
		// Liveness (Alive) is MEASURED by the collector's loopback check,
		// never inferred from the presence of an applied config (M-13).
		ConfigApplied: true,
		ListenAddr:    net.JoinHostPort(host, strconv.Itoa(cfg.ServerPort)),
		TLS:           tlsInbound,
		UDP:           udp,
	}, true
}

func (s *Service) Run(ctx context.Context) error {
	return s.RunWithReady(ctx, nil)
}

// RunWithReady reports successful initialization before entering the event loop.
func (s *Service) RunWithReady(ctx context.Context, ready func()) error {
	if err := config.CheckKernelEnabled(s.cfg.Kernel.Type); err != nil {
		return err
	}

	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer s.cert.Stop()
	defer s.cancelPendingApply()
	if s.freezeClient != nil {
		defer s.freezeClient.Stop()
	}
	if s.browseExporter != nil {
		defer s.browseExporter.Stop()
	}
	defer func() {
		select {
		case <-s.destlogStop:
		default:
			close(s.destlogStop)
		}
	}()

	if s.diag != nil {
		diagCtx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.diag.Run(diagCtx)
		}()
		defer func() {
			cancel()
			<-done
		}()
	}

	// Handshake: get WS config + initial data in one call
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}

	if ready != nil {
		ready()
	}

	// Set up tickers
	trackTicker := jitter.NewTicker(time.Duration(s.cfg.Node.TrackInterval) * time.Second)
	pushInterval := time.Duration(math.Max(float64(s.pushInterval), 5)) * time.Second
	pullInterval := time.Duration(s.pullInterval) * time.Second
	reportTicker := time.NewTicker(pushInterval)
	pullTicker := time.NewTicker(pullInterval)
	deviceReportTicker := jitter.NewTicker(time.Duration(s.cfg.Node.DeviceReportInterval) * time.Second)

	// WS discovery: when in REST-only mode, periodically re-handshake to check
	// if WS has been enabled. When WS is disconnected for too long, re-check
	// if it's still available.
	wsDiscoveryTicker := jitter.NewTicker(time.Duration(s.cfg.WS.DiscoveryInterval) * time.Second)

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer pullTicker.Stop()
	defer deviceReportTicker.Stop()
	defer wsDiscoveryTicker.Stop()

	s.startWSClient(ctx)
	defer s.stopWSClient()
	return s.runEvents(ctx, trackTicker.C, reportTicker, pullTicker, deviceReportTicker.C, wsDiscoveryTicker.C)
}

func (s *Service) runEvents(ctx context.Context, trackTicker <-chan time.Time, reportTicker, pullTicker *time.Ticker, deviceReportTicker, wsDiscoveryTicker <-chan time.Time) error {
	debouncedApplyCh := s.debouncedApplyChannel()
	renewalTicker := time.NewTicker(time.Second)
	defer renewalTicker.Stop()
	defer func() {
		s.wsResyncPending = false
		s.pullActive.Store(false)
	}()
	for {
		select {
		case <-ctx.Done():
			s.pushReportSync()
			return nil

		case <-renewalTicker.C:
			s.applyCertificateRenewal()
			s.checkWSDrops(ctx)
			if (s.wsResyncPending || s.configFullSyncNeeded || s.userFullSyncNeeded) && !s.hasPendingConfig() {
				s.pullViaAPIAsync(ctx)
			}

		case <-trackTicker:
			s.trackAndEnforce(ctx)

		case <-reportTicker.C:
			s.pushReportAsync(ctx)

		case <-deviceReportTicker:
			s.sendDeviceBatch(ctx)

		case <-pullTicker.C:
			// When WebSocket is connected, skip REST polling entirely.
			// Config/user updates arrive via WS push.
			if s.wsClient != nil && s.wsClient.IsConnected() {
				continue
			}
			nlog.Core().Debug("polling from API (ws not connected)")
			s.pullViaAPIAsync(ctx)

		case result := <-s.pullResults:
			s.checkWSDrops(ctx)
			s.drainMachineMailbox(ctx)
			for queued := len(s.wsEvents); queued > 0; queued-- {
				s.handleWSEvent(ctx, <-s.wsEvents)
			}
			s.applyPullResult(ctx, result)

		case <-wsDiscoveryTicker:
			s.wsDiscovery(ctx)

		case status := <-s.wsStatusCh:
			s.handleWSStatus(ctx, status)

		case <-s.machineMailboxCh:
			s.drainMachineMailbox(ctx)

		case event := <-s.wsEvents:
			s.checkWSDrops(ctx)
			s.handleWSEvent(ctx, event)

		case pending := <-debouncedApplyCh:
			// F1: a fired debounced apply executes here, on the event
			// loop goroutine — never on the timer goroutine — so
			// applyConfigNow stays serialized with every other apply.
			s.handleDebouncedApply(pending)
		}
	}
}

func (s *Service) initialSetup(ctx context.Context) error {
	// Register speed limit lookup with kernel unconditionally (before push/poll branch).
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	// Kernels whose consumers capture the limiter pointer once per
	// connection (xray's patched dispatcher) additionally receive the
	// stable-handle lookup so governance transitions reach existing
	// connections (G1-R1 P0-01).
	if sk, ok := s.kernel.(interface {
		SetStableSpeedLimitFunc(func(string) *rate.Limiter)
	}); ok {
		sk.SetStableSpeedLimitFunc(s.speedTracker.StableLimiter)
	}
	s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)

	bootstrap, err := s.source.Initial(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		return err
	}

	if s.cfg.Node.PushInterval == 0 && bootstrap.PushInterval > 0 {
		s.pushInterval = bootstrap.PushInterval
	} else {
		s.pushInterval = s.cfg.Node.PushInterval
	}
	if s.pushInterval == 0 {
		s.pushInterval = 60
	}

	if s.cfg.Node.PullInterval == 0 && bootstrap.PullInterval > 0 {
		s.pullInterval = bootstrap.PullInterval
	} else {
		s.pullInterval = s.cfg.Node.PullInterval
	}
	if s.pullInterval == 0 {
		s.pullInterval = 60
	}

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	s.machineMailbox = bootstrap.Mailbox
	if s.machineMailbox != nil {
		s.machineMailboxCh = s.machineMailbox.NotifyCh()
	}
	if bootstrap.Config == nil {
		if bootstrap.Push != nil {
			// In machine mode a shared WS client may be available before the first
			// per-node snapshot arrives. In that case we wait for subsequent WS/REST
			// updates instead of failing startup.
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}

	s.updateUserState(bootstrap.Users)
	if s.applyConfig(ctx, bootstrap.Config, computeConfigHash(bootstrap.Config), nil, nil) != configApplyApplied {
		return fmt.Errorf("apply initial configuration")
	}
	s.appliedConfigRevision, s.appliedUserRevision = bootstrap.ConfigRevision, bootstrap.UserRevision
	s.updateDiagnosticsGeneration()
	nlog.Core().Info("initial snapshot ready", "protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort, "users", len(bootstrap.Users))
	s.markMailboxReadyAndDrain(ctx)
	return nil
}

// applyRemoteOverrides updates service-level settings (log level, cert config)
// from the panel's NodeConfig. Returns true if cert paths changed (kernel restart needed).
func (s *Service) applyRemoteOverrides(ctx context.Context, nc *model.NodeSpec) bool {
	if nc == nil {
		return false
	}

	// Dynamic Log Level (Kernel)
	if nc.KernelLogLevel != "" && nc.KernelLogLevel != s.cfg.Kernel.LogLevel {
		nlog.Core().Info("cert: kernel log level override", "old", s.cfg.Kernel.LogLevel, "new", nc.KernelLogLevel)
		s.cfg.Kernel.LogLevel = nc.KernelLogLevel
	}

	// Certificate configuration from panel (panel-first: takes precedence over local config)
	if nc.CertConfig != nil {
		return s.applyNodeCert(ctx, nc.CertConfig)
	}

	// Legacy fields (deprecated: prefer cert_config)
	if nc.AutoTLS != s.cfg.Cert.AutoTLS {
		nlog.Core().Info("cert: auto_tls policy changed (deprecated field)", "new", nc.AutoTLS)
		s.cfg.Cert.AutoTLS = nc.AutoTLS
	}
	if nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain {
		s.cfg.Cert.Domain = nc.Domain
	}

	return false
}

// applyPanelCert converts a panel CertConfig into the local config format and
// reconfigures the cert manager. Reports whether cert paths changed.
func (s *Service) applyNodeCert(ctx context.Context, newCfg *config.CertConfig) bool {
	if newCfg == nil {
		return false
	}
	cfgCopy := *newCfg
	cfgCopy.CertDir = s.cfg.Cert.CertDir

	changed, err := s.cert.Reconfigure(ctx, cfgCopy)
	if err != nil {
		nlog.Core().Error("failed to apply runtime cert config", "mode", cfgCopy.CertMode, "error", err)
		return false
	}
	s.cfg.Cert = cfgCopy
	if changed {
		msg := fmt.Sprintf("cert: material updated, has_cert=%v", s.cert.HasCert())
		if s.nodeLog != nil {
			s.nodeLog.Info(msg)
		} else {
			nlog.Core().Info(msg)
		}
	}
	return changed
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	wsCtx, wsCancel := context.WithCancel(ctx)
	s.wsCancel = wsCancel
	push := s.wsClient
	done := make(chan struct{})
	s.wsDone = done
	go func() {
		defer close(done)
		push.Run(wsCtx)
	}()
}

func (s *Service) stopWSClient() {
	if s.wsCancel != nil {
		s.wsCancel()
		<-s.wsDone
		s.wsCancel = nil
	}
}

func (s *Service) markMailboxReadyAndDrain(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	// Seed the mailbox before draining buffered panel events.
	s.metricsMu.RLock()
	users := s.lastUsers
	config := s.lastConfig
	s.metricsMu.RUnlock()
	s.machineMailbox.SeedBaseline(users, config)
	s.machineMailbox.MarkReady()
	s.drainMachineMailbox(ctx)
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	if state.HasConfig {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: state.Config})
	}
	if state.HasUsers {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: state.Users})
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, DeviceUsers: state.DeviceUsers})
	}
	for _, event := range state.Events {
		s.handleWSEvent(ctx, event)
	}
	if state.NeedsReconcile {
		s.userRevision++
		s.requestWSResync(ctx, "machine_mailbox_reconcile")
	}
}

func (s *Service) checkWSDrops(ctx context.Context) {
	if push, ok := s.wsClient.(interface{ TakeDroppedEvents() bool }); ok && push.TakeDroppedEvents() {
		s.configRevision++
		s.userRevision++
		s.requestWSResync(ctx, "drop_detected")
	}
}

func (s *Service) requestWSResync(ctx context.Context, reason string) {
	if ctx.Err() != nil || !s.source.SupportsPolling() {
		return
	}
	s.resyncRevision++
	if !s.wsResyncPending {
		nlog.Core().Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
		s.wsResyncPending = true
	}
	s.pullViaAPIAsync(ctx)
}

func (s *Service) wsMetrics() map[string]interface{} {
	status := monitor.Collect()
	m := s.buildMetrics(status)
	m["kernel_status"] = s.kernel.IsRunning()
	return m
}

// handleWSStatus reacts to WS connectivity changes.

// - On disconnect: record timestamp, immediately REST poll.
// - On reconnect: rebuild and report local devices, then reconcile panel state.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.NeedsResync {
		s.requestWSResync(ctx, "drop_detected")
	}
	if status.Connected {
		s.metricsMu.Lock()
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		// Use nodeLog if available, otherwise core
		if s.nodeLog != nil {
			s.nodeLog.Info("ws connected")
		} else {
			nlog.Core().Info("ws connected")
		}
		s.sendDeviceBatch(ctx)
		// After reconnect, proactively pull once to ensure we haven't missed
		// any updates during the disconnection window.
		s.requestWSResync(ctx, "ws_connected")
	} else {
		s.metricsMu.Lock()
		if s.wsDisconnectAt.IsZero() {
			s.wsDisconnectAt = time.Now()
		}
		s.metricsMu.Unlock()
		if s.nodeLog != nil {
			s.nodeLog.Info("ws disconnected")
		} else {
			nlog.Core().Info("ws disconnected")
		}
		// Clear global device state on disconnect
		s.kernel.ClearGlobalDevices()
		s.pullViaAPIAsync(ctx)
	}
}

// wsDiscovery periodically checks WS availability:
//
//  1. REST-only mode (wsClient == nil): Re-handshake to check if panel now has
//     WS enabled. If so, create and start a WS client. This handles the case
//     where WS was not enabled at startup but enabled later.
//
//  2. WS disconnected for >10 min: Re-handshake to check if WS config changed.
//     If WS is now disabled, stop the WS client and switch to REST-only.
//     If WS config changed (different URL/channel), restart with new config.
func (s *Service) wsDiscovery(ctx context.Context) {
	if !s.source.SupportsDiscovery() {
		return
	}

	needsCheck := false
	if s.wsClient == nil {
		needsCheck = true
		nlog.Core().Debug("push discovery: no push client, checking if control plane enabled push")
	} else if !s.wsDisconnectAt.IsZero() && time.Since(s.wsDisconnectAt) > 10*time.Minute {
		needsCheck = true
		nlog.Core().Debug("push discovery: push disconnected for >10min, re-checking")
	}
	if !needsCheck {
		return
	}

	pushClient, err := s.source.Discover(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		nlog.Core().Debug("push discovery failed", "error", err)
		return
	}
	if s.source.SupportsPolling() {
		s.pullViaAPIAsync(ctx)
	}

	if pushClient != nil {
		if s.wsClient == nil {
			nlog.Core().Info("push discovery: control plane enabled push, creating client")
			s.metricsMu.Lock()
			s.wsClient = pushClient
			s.wsDisconnectAt = time.Time{}
			s.metricsMu.Unlock()
			s.startWSClient(ctx)
		}
	} else if s.wsClient != nil {
		nlog.Core().Info("push discovery: control plane disabled push, switching to polling")
		s.stopWSClient()
		s.metricsMu.Lock()
		s.wsClient = nil
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		s.wsCancel = nil
	}
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	if event.Session != 0 {
		if event.Session < s.wsSession {
			return
		}
		s.wsSession = event.Session
	}
	switch event.Type {
	case controlplane.EventSyncConfig:
		if event.Config == nil {
			return
		}
		if revisionOlder(event.StateRevision, s.appliedConfigRevision) {
			s.wsConfigBaseline = event.Session
			return
		}
		if revisionOlder(event.StateRevision, s.pendingConfigRevision()) {
			return
		}
		s.configRevision++
		binding := &configApplyBinding{wsRevision: event.StateRevision, wsSession: event.Session}
		switch s.applyConfig(ctx, event.Config, computeConfigHash(event.Config), nil, binding) {
		case configApplyApplied:
			s.finishWSConfig(event.StateRevision, event.Session)
		case configApplyFailed:
			s.configFullSyncNeeded = true
			s.requestWSResync(ctx, "config_apply_failed")
		}

	case controlplane.EventSyncUsers:
		if event.Users == nil {
			s.requestWSResync(ctx, "missing_user_snapshot")
			return
		}
		if revisionOlder(event.StateRevision, s.appliedUserRevision) {
			s.wsUserBaseline = event.Session
			return
		}
		s.userRevision++
		hash := computeUserHash(event.Users)
		if hash != s.lastUserHash {
			s.applyUserUpdate(ctx, event.Users, hash)
			if hash != s.lastUserHash {
				s.requestWSResync(ctx, "users_apply_failed")
				return
			}
		}
		s.appliedUserRevision = event.StateRevision
		s.wsUserBaseline = event.Session
		s.userFullSyncNeeded = false

	case controlplane.EventSyncUserDelta:
		s.userRevision++
		if event.BaseRevision == nil || event.StateRevision == nil || s.appliedUserRevision == nil ||
			*event.BaseRevision != *s.appliedUserRevision || *event.StateRevision != *event.BaseRevision+1 ||
			(event.Session != 0 && (s.wsConfigBaseline != event.Session || s.wsUserBaseline != event.Session)) {
			s.requestWSResync(ctx, "user_delta_requires_snapshot")
			return
		}
		if push, ok := s.wsClient.(controlplane.SessionDeviceReporter); ok && push.Session() != event.Session {
			s.requestWSResync(ctx, "user_delta_from_old_session")
			return
		}
		if !s.applyUserDelta(ctx, event.DeltaAction, event.DeltaUsers) {
			s.appliedUserRevision = nil
			s.lastUserHash = ""
			s.requestWSResync(ctx, "user_delta_apply_failed")
			return
		}
		s.appliedUserRevision = event.StateRevision

	case controlplane.EventSyncDevices:
		// Sync global device state
		if event.DeviceUsers != nil {
			s.kernel.UpdateGlobalDevices(event.DeviceUsers)
		}

	default:
		nlog.Core().Debug(fmt.Sprintf("unknown ws event: %v", event.Type))
	}
}

func (s *Service) currentWSSession(session uint64) bool {
	if session != s.wsSession {
		return false
	}
	push, ok := s.wsClient.(controlplane.SessionDeviceReporter)
	return session == 0 || !ok || push.Session() == session
}

func (s *Service) finishWSConfig(revision *uint64, session uint64) {
	s.appliedConfigRevision = revision
	s.updateDiagnosticsGeneration()
	s.wsConfigBaseline = session
}

func revisionOlder(candidate, applied *uint64) bool {
	return candidate != nil && applied != nil && *candidate < *applied
}

// pullViaAPIAsync fetches config/users from the panel API in a background
// goroutine and sends the result to pullResults for the main goroutine to apply.
func (s *Service) pullViaAPIAsync(ctx context.Context) {
	if ctx.Err() != nil || !s.source.SupportsPolling() {
		return
	}
	if !s.pullActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("pull already in progress, skipping")
		return
	}
	if s.pullBackoff.shouldSkip() {
		nlog.Core().Debug("skipping pull due to backoff")
		s.pullActive.Store(false)
		return
	}

	result := pullResult{
		configRevision: s.configRevision, userRevision: s.userRevision,
		resyncRevision: s.resyncRevision, wsSession: s.wsSession,
	}
	pollCtx := ctx
	if s.configFullSyncNeeded || s.wsResyncPending || s.userFullSyncNeeded ||
		s.configRevision != s.polledConfigRevision || s.userRevision != s.polledUserRevision {
		pollCtx = controlplane.FullPoll(ctx)
	}
	go func() {
		snapshot, err := s.source.Poll(pollCtx)
		if err != nil {
			nlog.Core().Error("poll control plane failed", "error", err)
			s.pullBackoff.onFailure()
			result.failed = true
		} else {
			s.pullBackoff.onSuccess()
			result.config, result.users, result.commit = snapshot.Config, snapshot.Users, snapshot.Commit
			result.commitConfig, result.commitUsers = snapshot.CommitConfig, snapshot.CommitUsers
			result.configETag, result.userETag = snapshot.ConfigETag, snapshot.UserETag
			result.panelConfigRevision, result.panelUserRevision = snapshot.ConfigRevision, snapshot.UserRevision
			if result.config != nil {
				result.configHash = computeConfigHash(result.config)
			}
			if result.users != nil {
				result.userHash = computeUserHash(result.users)
			}
		}
		select {
		case s.pullResults <- result:
		case <-ctx.Done():
			s.pullActive.Store(false)
		}
	}()
}

func (s *Service) pullConfigCurrent(result pullResult) bool {
	return result.configRevision == s.configRevision &&
		!revisionOlder(result.panelConfigRevision, s.appliedConfigRevision) &&
		!revisionOlder(result.panelConfigRevision, s.pendingConfigRevision())
}

func (s *Service) pullUsersCurrent(result pullResult) bool {
	return result.userRevision == s.userRevision && !revisionOlder(result.panelUserRevision, s.appliedUserRevision)
}

// applyPullResult rechecks both local revision domains at the commit point.
func (s *Service) applyPullResult(ctx context.Context, result pullResult) {
	defer s.pullActive.Store(false)
	if result.failed || ctx.Err() != nil {
		return
	}

	configCurrent := s.pullConfigCurrent(result)
	usersApplied := s.pullUsersCurrent(result)
	usersChanged := usersApplied && result.users != nil && result.userHash != s.lastUserHash
	configChanged := configCurrent && result.config != nil && (result.configHash != s.lastConfigHash || s.configNeedsApply)
	combined := configChanged && usersChanged && len(result.users) != 0
	if usersChanged && !combined {
		s.applyUserUpdate(ctx, result.users, result.userHash)
		usersApplied = result.userHash == s.lastUserHash
	}

	outcome := configApplyResult(configCurrent)
	if configCurrent && result.config != nil {
		bound := result
		var users []model.UserSpec
		if combined {
			users = result.users
		} else {
			bound.userETag = nil
		}
		binding := &configApplyBinding{pull: &bound, usersApplied: !combined && usersApplied, userBaselineHash: s.lastUserHash}
		outcome = s.applyConfig(ctx, result.config, result.configHash, users, binding)
		if combined {
			usersApplied = outcome == configApplyApplied
			if outcome == configApplyFailed && s.kernel.IsRunning() {
				// The previous listener may still serve after config validation fails.
				s.applyUserUpdate(ctx, result.users, result.userHash)
				usersApplied = result.userHash == s.lastUserHash
			}
		}
		if outcome == configApplyFailed {
			s.configFullSyncNeeded = true
		}
	}

	// A 304 cannot acknowledge the pending config or clear a failed apply.
	waitingForConfig := configCurrent && result.config == nil && (s.hasPendingConfig() || s.configFullSyncNeeded)
	if outcome == configApplyQueued || waitingForConfig {
		if !combined {
			s.commitPullResources(result, false, usersApplied)
			s.publishPullUsers(result, usersApplied)
			if s.machineMailbox != nil && usersApplied && result.users != nil {
				s.machineMailbox.SyncBaseline(s.lastUsers, nil)
			}
			if !usersApplied {
				s.wsResyncPending = true
				if result.users != nil {
					s.userFullSyncNeeded = true
				}
			}
		}
		return
	}
	configApplied := outcome == configApplyApplied
	s.commitPullResources(result, configApplied, usersApplied)
	s.finishPull(result, configApplied, usersApplied, true)
}

func (s *Service) commitPullResources(result pullResult, configApplied, usersApplied bool) {
	if result.commitConfig == nil && result.commitUsers == nil && result.commit != nil {
		result.commit(configApplied, usersApplied)
		return
	}
	if configApplied && result.config != nil && result.commitConfig != nil {
		result.commitConfig(true)
	}
	if usersApplied && result.users != nil && result.commitUsers != nil {
		result.commitUsers(true)
	}
}

func (s *Service) publishPullUsers(result pullResult, usersApplied bool) {
	if usersApplied {
		s.polledUserRevision = result.userRevision
		if result.users != nil {
			s.appliedUserRevision = result.panelUserRevision
		}
	}
}

func (s *Service) finishPull(result pullResult, configApplied, usersApplied, publishUsers bool) {
	if configApplied {
		s.polledConfigRevision = result.configRevision
		if result.config != nil {
			s.configFullSyncNeeded = false
			s.appliedConfigRevision = result.panelConfigRevision
			s.updateDiagnosticsGeneration()
		}
	}
	if publishUsers {
		s.publishPullUsers(result, usersApplied)
	}
	if result.users != nil && publishUsers && usersApplied {
		s.userFullSyncNeeded = false
	}

	// A full, versioned REST reconciliation can also establish the baseline
	// when the node attached after the shared connection's initial snapshots.
	if configApplied && usersApplied && result.config != nil && result.users != nil &&
		result.panelConfigRevision != nil && result.panelUserRevision != nil && result.wsSession == s.wsSession {
		s.wsConfigBaseline, s.wsUserBaseline = s.wsSession, s.wsSession
	}

	if s.machineMailbox != nil {
		var users []model.UserSpec
		var cfg *model.NodeSpec
		if publishUsers && usersApplied && result.users != nil {
			users = s.lastUsers
		}
		if configApplied && result.config != nil {
			cfg = s.lastConfig
		}
		s.machineMailbox.SyncBaseline(users, cfg)
	}
	if configApplied && usersApplied && result.resyncRevision == s.resyncRevision {
		s.wsResyncPending = false
	} else if !configApplied || !usersApplied {
		s.wsResyncPending = true
	}
}

// ─── User state helpers ─────────────────────────────────────────────────────

func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	_, _ = s.prepareUserState(users)
}

func (s *Service) prepareUserState(users []model.UserSpec) (prevUsers []model.UserSpec, prevHash string) {
	if users == nil {
		users = []model.UserSpec{}
	}

	s.metricsMu.RLock()
	prevUsers = slices.Clone(s.lastUsers)
	s.metricsMu.RUnlock()
	prevHash = s.lastUserHash

	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()

	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec{}, users...)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
	return prevUsers, prevHash
}

func (s *Service) restoreUserState(users []model.UserSpec, hash string) {
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
	s.metricsMu.Lock()
	s.lastUsers = slices.Clone(users)
	s.metricsMu.Unlock()
	s.lastUserHash = hash
}

func (s *Service) applyCertificateRenewal() {
	if s.cert.PendingRenewal() != 0 && s.lastConfig != nil && len(s.lastUsers) != 0 {
		s.startKernel(s.lastConfig, s.lastUsers)
	}
}

// startKernel starts (or restarts) the kernel with the given config/users and
// records the successfully applied state. Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	renewal := s.cert.PendingRenewal()
	tls := s.cert.TLSCert()
	if err := s.kernel.Start(nc, users, tls); err != nil {
		nlog.Core().Error("failed to start kernel", "error", err)
		return false
	}

	if renewal != 0 && tls.HasCert() {
		s.cert.ConfirmRenewal(renewal)
	}
	s.appliedMu.Lock()
	s.appliedState.Config = nc
	s.appliedState.Users = users
	s.appliedMu.Unlock()

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s active_limiters=%d", msg, s.speedTracker.LimitedUserCount())
		s.nodeLog.Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(users)))
	return true
}

// startWithCandidateUsers starts a stopped kernel directly with a
// candidate user set (NODE-012). The decision is made against the
// CANDIDATE set, never against the previously applied one: the old
// ensureRunning() helper judged by the stale set, so a node that had
// started with zero users discarded every later user-only update and
// could never pick up its first user. On start failure the previous
// state is restored and false is returned.
func (s *Service) startWithCandidateUsers(users []model.UserSpec) bool {
	if s.kernel.IsRunning() {
		return true
	}
	if s.lastConfig == nil || len(users) == 0 {
		return false
	}
	prevUsers, prevHash := s.prepareUserState(users)
	if !s.startKernel(s.lastConfig, users) {
		s.restoreUserState(prevUsers, prevHash)
		return false
	}
	return true
}

// ─── User update entry points ───────────────────────────────────────────────

// applyUserUpdate replaces the full user set and hot-swaps the kernel.
// Called from WS sync.users and REST polling.
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, newHash string) {
	if !s.kernel.IsRunning() {
		// NODE-012: judge by the candidate set. With a stopped kernel
		// and a non-empty candidate set + config, start the kernel
		// with the new set directly; with nothing startable, still
		// record the authoritative set so state and hashes stay
		// truthful for the next update.
		if s.startWithCandidateUsers(users) {
			if newHash != "" {
				s.lastUserHash = newHash
			}
			return
		}
		if s.lastConfig == nil || len(users) == 0 {
			s.updateUserState(users)
		}
		return
	}

	prevUsers, prevHash := s.prepareUserState(users)
	added, removed, err := s.kernel.UpdateUsers(users)
	if err != nil {
		nlog.Core().Warn(fmt.Sprintf("UpdateUsers failed, restarting kernel: %v", err))
		if !s.startKernel(s.lastConfig, users) {
			s.restoreUserState(prevUsers, prevHash)
		}
		return
	}
	if newHash != "" {
		s.lastUserHash = newHash
	}
	if s.nodeLog != nil && (added > 0 || removed > 0) {
		s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
	}
}

// applyUserDelta commits the candidate user set through the kernel's full-set update path.
func (s *Service) applyUserDelta(ctx context.Context, action string, deltaUsers []model.UserSpec) bool {
	var users []model.UserSpec
	switch action {
	case "add":
		users = mergeUsers(s.lastUsers, deltaUsers)
	case "remove":
		users = subtractUsers(s.lastUsers, deltaUsers)
	default:
		nlog.Core().Warn(fmt.Sprintf("unknown user delta action: %s", action))
		return false
	}

	hash := computeUserHash(users)
	if hash != s.lastUserHash {
		s.applyUserUpdate(ctx, users, hash)
	}
	return hash == s.lastUserHash
}

// mergeUsers overlays deltaUsers onto base (keyed by ID). New users are
// appended, existing users have their properties overwritten.
func mergeUsers(base, delta []model.UserSpec) []model.UserSpec {
	// Handle nil slices
	if base == nil {
		base = []model.UserSpec{}
	}
	if delta == nil {
		return base
	}

	m := make(map[int]model.UserSpec, len(base))
	for _, u := range base {
		m[u.ID] = u
	}
	for _, u := range delta {
		m[u.ID] = u
	}
	out := make([]model.UserSpec, 0, len(m))
	for _, u := range m {
		out = append(out, u)
	}
	return out
}

// subtractUsers returns base with all users in delta removed.
func subtractUsers(base, delta []model.UserSpec) []model.UserSpec {
	if base == nil {
		return nil
	}
	if delta == nil || len(delta) == 0 {
		return base
	}
	removeSet := make(map[int]struct{}, len(delta))
	for _, u := range delta {
		removeSet[u.ID] = struct{}{}
	}
	out := make([]model.UserSpec, 0, len(base))
	for _, u := range base {
		if _, ok := removeSet[u.ID]; !ok {
			out = append(out, u)
		}
	}
	return out
}

// applyConfigNow publishes the config and hash only after kernel confirmation.
// Callers go through applyConfig (reload_sched.go), which adds the
// unchanged-skip, the ordinary-change debounce and the security bypass.
func (s *Service) applyConfigNow(ctx context.Context, candidate *model.NodeSpec, hash string, users []model.UserSpec) bool {
	if hash == s.lastConfigHash && !s.configNeedsApply {
		return true
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), candidate, s.cert.TLSCert()); err != nil {
		nlog.Core().Warn("runtime config validation failed", "error", err)
		return false
	}
	var previousUsers []model.UserSpec
	var previousUserHash string
	if users != nil {
		previousUsers, previousUserHash = s.prepareUserState(users)
	}
	s.applyRemoteOverrides(ctx, candidate)
	if len(s.lastUsers) == 0 {
		s.kernel.Stop()
		s.appliedMu.Lock()
		s.appliedState.Users = nil
		s.appliedMu.Unlock()
	} else {
		reloaded := false
		if s.kernel.IsRunning() {
			if err := s.kernel.Reload(candidate, s.lastUsers, s.cert.TLSCert()); err != nil {
				if errors.Is(err, kernel.ErrReloadKeepsRunning) {
					nlog.Core().Warn("kernel replacement rejected, keeping current kernel", "error", err)
					if users != nil {
						s.restoreUserState(previousUsers, previousUserHash)
					}
					return false
				}
				nlog.Core().Warn("reload failed, restarting", "error", err)
				// A partial Reload may already have removed the previous inbound.
				s.kernel.Stop()
			} else {
				reloaded = true
			}
		}
		if !reloaded && !s.startKernel(candidate, s.lastUsers) {
			s.configNeedsApply = true
			if users != nil {
				s.restoreUserState(previousUsers, previousUserHash)
			}
			return false
		}
		s.appliedMu.Lock()
		s.appliedState.Users = s.lastUsers
		s.appliedMu.Unlock()
	}
	s.appliedMu.Lock()
	s.appliedState.Config = candidate
	s.appliedMu.Unlock()
	s.metricsMu.Lock()
	s.lastConfig = candidate
	s.metricsMu.Unlock()
	s.lastConfigHash = hash
	s.lastTLSHash = tlsMaterialHash(s.cert.TLSCert())
	s.configNeedsApply = false
	return true
}

func (s *Service) trackAndEnforce(ctx context.Context) bool {
	traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(ctx)
	if err != nil {
		nlog.Core().Debug("get user traffic failed", "error", err)
		return false
	}

	s.tracker.Process(traffic, aliveIPs, connCount)

	// Only log stats if there's actual traffic or connections
	if connCount > 0 || len(traffic) > 0 {
		if s.nodeLog != nil {
			s.nodeLog.Debug(fmt.Sprintf("tracker: %d conns, %d users online", connCount, len(traffic)))
		} else {
			nlog.TrackerStats(connCount, len(traffic))
		}
	}
	return true
}

// pushReportAsync keeps slow HTTP off the event loop and starts at most one sender.
func (s *Service) pushReportAsync(ctx context.Context) {
	if !s.sink.SupportsReporting() {
		return
	}
	if s.pushDone != nil {
		select {
		case <-s.pushDone:
		default:
			return
		}
	}
	if s.pushBackoff.shouldSkip() || !s.trackAndEnforce(ctx) {
		return
	}
	done := make(chan struct{})
	s.pushDone = done
	go func() {
		defer close(done)
		if !s.queueReports() {
			return
		}
		if !s.sendReports(ctx) {
			s.pushBackoff.onFailure()
			return
		}
		s.pushBackoff.onSuccess()
	}()
}

// pushReportSync joins the sender, settles the stopped kernel, and saves all
// outstanding windows before attempting delivery in order.
func (s *Service) pushReportSync() {
	if s.pushDone != nil {
		<-s.pushDone
	}
	if !s.sink.SupportsReporting() {
		s.kernel.Stop()
		return
	}
	// Sample before Stop for kernels that release live state, then sample
	// again to include traffic accounted for during Stop and retirement.
	s.trackAndEnforce(context.Background())
	s.kernel.Stop()
	s.trackAndEnforce(context.Background())
	if !s.queueReports() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.sendReports(ctx)
}

func (s *Service) queueReports() bool {
	if err := s.tracker.QueuePending(); err != nil {
		nlog.Core().Error("failed to persist traffic queue", "error", err)
		return false
	}
	return true
}

func (s *Service) sendReports(ctx context.Context) bool {
	batch := s.tracker.Unacked()
	if batch == nil {
		return s.sendReport(ctx, nil)
	}
	for batch != nil && ctx.Err() == nil {
		if !s.sendReport(ctx, batch) {
			return false
		}
		batch = s.tracker.Unacked()
	}
	return ctx.Err() == nil
}

func (s *Service) sendReport(ctx context.Context, batch *tracker.Batch) bool {
	var traffic map[int][2]int64
	var batchMeta *controlplane.TrafficBatchMeta
	if batch != nil {
		traffic = batch.Data
		batchMeta = &controlplane.TrafficBatchMeta{BatchID: batch.ID, CollectedFrom: batch.CollectedFrom, CollectedTo: batch.CollectedTo}
	}
	aliveIPs, _, count := s.tracker.AliveSnapshot()
	if len(aliveIPs) == 0 && count > 0 {
		// Keep reporting traffic while a live connection has no observable IP.
		aliveIPs = nil
	}
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()
	if err := s.sink.Report(controlplane.ReportPayload{Context: ctx, Traffic: traffic, TrafficBatch: batchMeta, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
		nlog.Core().Warn("failed to push report", "error", err)
		return false
	}
	nlog.ReportPushed(len(traffic), len(online))
	return batch == nil || s.tracker.AckBatch(batch.ID)
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	s.metricsMu.RLock()
	lastUsers := s.lastUsers
	wsClient := s.wsClient
	s.metricsMu.RUnlock()

	m := make(map[string]interface{})
	online := s.tracker.CurrentOnline()

	m["uptime"] = status.Uptime
	m["goroutines"] = status.Goroutines

	// Active connections (last measured during tracker.Process()).
	m["active_connections"] = s.tracker.ActiveConnections()
	m["total_connections"] = s.tracker.TotalConnections()
	m["active_users"] = len(online)
	m["total_users"] = len(lastUsers)

	// Speed
	m["inbound_speed"] = s.tracker.InboundSpeed()
	m["outbound_speed"] = s.tracker.OutboundSpeed()

	// Per-core CPU usage (if available).
	if len(status.CPUPerCore) > 0 {
		m["cpu_per_core"] = status.CPUPerCore
	}

	m["load"] = map[string]interface{}{
		"load1":  status.Load1,
		"load5":  status.Load5,
		"load15": status.Load15,
	}

	// Speed Limiter metrics. bps_supported is the SB-GOV G1 capability
	// marker: agents built before G1 never report it, which is how the
	// panel detects nodes that would silently ignore speed_limit_bps.
	m["speed_limiter"] = map[string]interface{}{
		"has_limits":        s.speedTracker.HasLimits(),
		"limited_users":     s.speedTracker.LimitedUserCount(),
		"bps_supported":     true,
		"bps_limited_users": s.speedTracker.BpsLimitedUserCount(),
	}

	// N1-12 UDP-1 (E): reload scheduling counters — skipped unchanged
	// applies, coalesced ordinary reloads, security bypasses.
	m["reload_scheduling"] = map[string]interface{}{
		"skipped_unchanged": s.reloadSkippedUnchanged.Load(),
		"coalesced":         s.reloadCoalesced.Load(),
		"security_bypass":   s.reloadSecurityBypass.Load(),
	}

	// GC metrics.
	m["gc"] = map[string]interface{}{
		"num_gc":        status.NumGC,
		"last_pause_ms": status.LastPauseMS,
	}

	// API metrics.
	api := s.source.Metrics()
	m["api"] = map[string]interface{}{
		"success": api.Success,
		"failure": api.Failure,
	}

	// WebSocket status.
	wsEnabled := wsClient != nil
	wsConnected := wsEnabled && wsClient.IsConnected()
	m["ws"] = map[string]interface{}{
		"enabled":   wsEnabled,
		"connected": wsConnected,
	}

	// Limiter metrics.
	lm := s.limiter.SnapshotMetrics()
	m["limits"] = map[string]interface{}{
		"device_limit_events": lm.DeviceLimitEvents,
		"speed_limited_users": s.speedTracker.LimitedUserCount(),
	}
	if s.destRing != nil {
		// CoverageHours reports read failures separately (NU-6
		// M-3448): surface them instead of letting a failed read
		// pose as zero coverage.
		coverage, coverageErr := s.destRing.CoverageHours(time.Now().UTC())
		log3Status := map[string]interface{}{
			"coverage_hours_actual": coverage,
			"ring_volume_bytes":     s.destRing.DiskBytes(),
			"ring_capacity_bytes":   int64(log3pkg.Capacity),
		}
		if coverageErr != nil {
			log3Status["coverage_error"] = coverageErr.Error()
		}
		m["log3"] = log3Status
	}

	return m
}

// computeConfigHash returns a deterministic hash of the node config.
// It uses JSON marshaling to ensure all fields are captured, ensuring that
// any configuration change correctly triggers a kernel reload.
func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	h := sha256.New()
	// We marshal the entire config to be safe. Node config updates are low-frequency,
	// so the robustness of capturing all fields outweighs the micro-performance of manual hashing.
	data, _ := json.Marshal(cfg)
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// computeUserHash returns a deterministic hash of the user list for change detection.
// Uses direct byte encoding instead of binary.Write to avoid reflection overhead.
func computeUserHash(users []model.UserSpec) string {
	sorted := make([]model.UserSpec, len(users))
	copy(sorted, users)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	var buf [8]byte
	for _, u := range sorted {
		binary.LittleEndian.PutUint64(buf[:], uint64(u.ID))
		h.Write(buf[:])
		io.WriteString(h, u.UUID)
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.DeviceLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimitBps))
		h.Write(buf[:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ─── Device management ──────────────────────────────────────────────────

// sendDeviceBatch reports local device snapshot to panel via WS.
func (s *Service) sendDeviceBatch(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	push, hasSession := s.wsClient.(controlplane.SessionDeviceReporter)
	var session uint64
	if hasSession {
		session = push.Session()
		if session == 0 {
			return
		}
	} else if !s.wsClient.IsConnected() {
		return
	}
	if !s.trackAndEnforce(ctx) {
		return
	}
	devices, _, count := s.tracker.AliveSnapshot()
	if len(devices) == 0 && count > 0 {
		return
	}
	if hasSession {
		push.SendDeviceReportForSession(devices, session)
	} else {
		s.sink.ReportDevices(s.wsClient, devices)
	}
}

// ─── Runtime validation ─────────────────────────────────────────────────

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, cfg.Kernel.Type)
	}
	if err := validateTLSRequirements(spec, tls, cfgKernelType(cfg)); err != nil {
		return err
	}
	if err := validateRuntimeCertConfig(spec); err != nil {
		return err
	}
	return nil
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert, kernelType string) error {
	needsCert := false
	switch spec.Protocol {
	case "hysteria", "hysteria2", "tuic", "anytls":
		needsCert = true
	case "trojan":
		if spec.TLS != 2 {
			needsCert = true
		}
	}
	if needsCert && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files", spec.Protocol)
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec, kernelType); err != nil {
			return err
		}
	}
	return nil
}

func hasUsableTLSConfig(spec *model.NodeSpec, tls kernel.TLSCert) bool {
	if tls.HasCert() {
		return true
	}
	if spec == nil || spec.CertConfig == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	switch mode {
	case "self":
		return true
	case "content":
		return strings.TrimSpace(spec.CertConfig.CertContent) != "" && strings.TrimSpace(spec.CertConfig.KeyContent) != ""
	case "file":
		return strings.TrimSpace(spec.CertConfig.CertFile) != "" && strings.TrimSpace(spec.CertConfig.KeyFile) != ""
	case "http":
		return strings.TrimSpace(spec.CertConfig.Domain) != ""
	case "dns":
		return strings.TrimSpace(spec.CertConfig.Domain) != "" && strings.TrimSpace(spec.CertConfig.DNSProvider) != ""
	default:
		return false
	}
}

func validateRuntimeCertConfig(spec *model.NodeSpec) error {
	if spec == nil || spec.CertConfig == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	if mode != "dns" {
		return nil
	}
	provider := strings.TrimSpace(spec.CertConfig.DNSProvider)
	if provider == "" {
		return fmt.Errorf("dns cert mode requires cert_config.dns_provider")
	}
	if _, ok := dnsproviders.Get(provider); !ok {
		return fmt.Errorf("unsupported cert_config.dns_provider %q (supported: %s)", provider, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return nil
}

func validateRealityRequirements(spec *model.NodeSpec, _ string) error {
	if spec.TLSSettings == nil {
		return fmt.Errorf("reality tls requires tls_settings")
	}
	privateKey := strings.TrimSpace(stringValue(spec.TLSSettings["private_key"]))
	serverName := strings.TrimSpace(stringValue(spec.TLSSettings["server_name"]))
	dest := strings.TrimSpace(stringValue(spec.TLSSettings["dest"]))
	if privateKey == "" {
		return fmt.Errorf("reality tls requires tls_settings.private_key")
	}
	if serverName == "" && dest == "" {
		return fmt.Errorf("reality tls requires tls_settings.server_name or tls_settings.dest")
	}
	return nil
}

func cfgKernelType(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(cfg.Kernel.Type))
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	default:
		return ""
	}
}
