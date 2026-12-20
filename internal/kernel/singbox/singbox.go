package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/include"
	singLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"golang.org/x/time/rate"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/diagnostics"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/log3"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

// drainTimeout is how long stop() waits for in-flight connections to finish
// naturally after closing all listen sockets, before hard-killing them.
const drainTimeout = 5 * time.Second

// SingBox implements kernel.Kernel by embedding sing-box as a Go library.
//
// User operations (AddUsers/RemoveUsers/UpdateUsers) use sing-box's native
// UpdatableInbound interface, which hot-swaps user credentials without
// restarting listeners — zero connection disruption.
type SingBox struct {
	diagnostics *diagnostics.Collector
	destlog     *log3.Aggregator
	destRing    *log3.Ring
	log3Enabled bool
	cfg         config.KernelConfig
	outbounds   []byte // serialized outbound configuration of the running instance
	routes      []byte
	// Serialized dns/endpoints/experimental sections of the running
	// instance (F-N-13-30): Reload compares them so changes there take
	// the full-replace path instead of being silently dropped.
	dnsJSON          []byte
	endpointsJSON    []byte
	experimentalJSON []byte
	lastGenHash      string // canonical hash of the generated config (see canonical.go)
	reloadNoOps      uint64 // Reload calls skipped as effective no-ops (under s.mu)
	cachePath        string

	platform adapter.PlatformInterface

	// Serialize instance installs against Stop joining retiring instances.
	lifecycleMu sync.Mutex

	mu     sync.RWMutex
	box    *box.Box
	ctx    context.Context
	cancel context.CancelFunc

	users      []model.UserSpec
	nodeConfig *model.NodeSpec
	tls        kernel.TLSCert

	// connTracker is our lightweight in-process byte/IP tracker.
	// Created fresh on every Start (full restart).
	// Survives Reload (hot-swap) since live connections persist.
	connTracker *ConnTracker

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	// Set once by SetSpeedLimitFunc and forwarded to every new ConnTracker.
	speedLimitFunc func(string) *rate.Limiter

	// deviceLimitFunc resolves a user UUID to (limit, hasLimit) for gate-keeping.
	// Set once by SetDeviceLimitFunc and forwarded to every new ConnTracker.
	deviceLimitFunc func(string) (int, bool)

	retiredTrackers map[*ConnTracker]map[string]int
	retiring        sync.WaitGroup
	traffic         trafficCounters
}

func New(cfg config.KernelConfig) *SingBox {
	return &SingBox{cfg: cfg}
}

var _ kernel.Kernel = (*SingBox)(nil)

func (s *SingBox) Name() string { return "sing-box" }

func (s *SingBox) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  false,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       true,
	}
}

func (s *SingBox) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "hysteria2", "tuic", "naive", "socks", "http", "anytls", "mieru",
	}
}

// SetDiagnostics attaches the node collector before the first Start.
func (s *SingBox) SetDiagnostics(collector *diagnostics.Collector) {
	s.diagnostics = collector
}

func (s *SingBox) ConfigureLog3(disabled bool, dataDir string, machineID int, token string, nodeID int) {
	if disabled {
		s.destRing = log3.DisabledRing()
		s.destlog = log3.NewAggregator(s.destRing, nodeID, 1)
		s.log3Enabled = false
		return
	}
	if dataDir == "" {
		dataDir = filepath.Join(s.cfg.ConfigDir, "ring")
		// FP-N-30: migrate the pre-rename ring directory so existing
		// browse-log state survives the rename.
		if _, err := os.Stat(dataDir); os.IsNotExist(err) {
			legacyDir := filepath.Join(s.cfg.ConfigDir, "log3-ring")
			if _, err := os.Stat(legacyDir); err == nil {
				_ = os.Rename(legacyDir, dataDir)
			}
		}
	}
	ring, err := log3.NewRing(dataDir, machineID, token)
	if err != nil {
		nlog.Core().Warn("could not initialize LOG-3 ring", "error", err)
		s.destRing = log3.DisabledRing()
		s.log3Enabled = false
	} else {
		s.destRing = ring
		s.log3Enabled = true
	}
	s.destlog = log3.NewAggregator(s.destRing, nodeID, 1)
}

func (s *SingBox) Destlog() (*log3.Aggregator, *log3.Ring) { return s.destlog, s.destRing }

func (s *SingBox) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.startLocked(nodeConfig, users, tls, buildConfig(s.cfg, nodeConfig, users, tls, s.log3Enabled))
}

func (s *SingBox) startLocked(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert, cfgMap M) error {
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	outbounds, err := json.Marshal(cfgMap["outbounds"])
	if err != nil {
		return fmt.Errorf("marshal outbounds: %w", err)
	}

	routes, err := json.Marshal(cfgMap["route"])
	if err != nil {
		return fmt.Errorf("marshal routes: %w", err)
	}

	nlog.Core().Debug("sing-box config generated", "len", len(data))

	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)
	if s.platform != nil {
		ctx = service.ContextWith[adapter.PlatformInterface](ctx, s.platform)
	}

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		cancel()
		return fmt.Errorf("parse sing-box options: %w", err)
	}

	// Save old state before creating the new instance.
	oldBox := s.box
	oldCancel := s.cancel
	oldCtx := s.ctx
	oldTracker := s.connTracker
	oldUsers := s.users

	cachePath, stagedCache, err := s.stageReplacementCache(ctx, opts.Experimental)
	if err != nil {
		cancel()
		return fmt.Errorf("stage sing-box cache: %w", err)
	}
	if stagedCache != "" {
		cancelContext := cancel
		cancel = func() {
			cancelContext()
			_ = os.Remove(stagedCache)
		}
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return fmt.Errorf("create sing-box instance: %w", err)
	}

	// Fresh tracker on full restart.
	tracker := NewConnTracker(0)
	tracker.traffic = &s.traffic
	tracker.diagnostics = s.diagnostics
	tracker.destlog = s.destlog
	tracker.SetUserMap(buildUserMap(users))
	if oldTracker != nil {
		oldTracker.globalMu.RLock()
		tracker.globalDevices = oldTracker.globalDevices
		tracker.globalLastUpdate = oldTracker.globalLastUpdate
		oldTracker.globalMu.RUnlock()
	}
	if s.speedLimitFunc != nil {
		tracker.SetSpeedLimitFunc(s.speedLimitFunc)
	}
	if s.deviceLimitFunc != nil {
		tracker.SetDeviceLimitFunc(s.deviceLimitFunc)
	}

	instance.Router().AppendTracker(tracker)

	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return fmt.Errorf("start sing-box: %w", err)
	}

	if stagedCache != "" {
		if err := os.Rename(stagedCache, cachePath); err != nil {
			nlog.Core().Warn("could not publish replacement sing-box cache", "error", err)
		}
	}

	// New instance started successfully — swap state.
	s.box = instance
	s.outbounds = outbounds
	s.routes = routes
	s.dnsJSON, _ = json.Marshal(cfgMap["dns"])
	s.endpointsJSON, _ = json.Marshal(cfgMap["endpoints"])
	s.experimentalJSON, _ = json.Marshal(cfgMap["experimental"])
	// M-04/M-04-R1: an unavailable hash is never recorded as the applied
	// fingerprint, and a successful apply whose hash is unavailable
	// CLEARS the previous fingerprint — otherwise returning to an older
	// config would compare equal against its stale fingerprint and be
	// wrongly skipped while a different config is actually running.
	s.noteAppliedGenHash(canonicalGeneratedHash(cfgMap))
	s.cachePath = cachePath
	s.ctx = ctx
	s.cancel = cancel
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls

	s.connTracker = tracker

	// Recycle old instance in background — drain then close.
	if oldBox != nil {
		if oldTracker != nil {
			if s.retiredTrackers == nil {
				s.retiredTrackers = make(map[*ConnTracker]map[string]int)
			}
			s.retiredTrackers[oldTracker] = buildUserMap(oldUsers)
			s.updateTrackerUsersLocked(users)
		}
		// Stop the old listener before returning so subsequent connections
		// use the new router. Established TCP connections continue draining.
		if im := service.FromContext[adapter.InboundManager](oldCtx); im != nil {
			_ = im.Close()
		}
		s.retiring.Go(func() {
			recycleOldBox(oldBox, oldCancel, oldTracker)
			s.mu.Lock()
			delete(s.retiredTrackers, oldTracker)
			s.mu.Unlock()
		})
	}

	nlog.Core().Debug("sing-box started", "users", len(users))
	return nil
}

// stageReplacementCache snapshots the live database when both instances use
// the same path. bbolt takes an exclusive lock for each open database.
func (s *SingBox) stageReplacementCache(ctx context.Context, experimental *option.ExperimentalOptions) (path, staged string, err error) {
	if experimental == nil || experimental.CacheFile == nil || !experimental.CacheFile.Enabled {
		return "", "", nil
	}
	cache := experimental.CacheFile
	path = cache.Path
	if path == "" {
		path = "cache.db"
	}
	path, err = filepath.Abs(filemanager.BasePath(ctx, path))
	if err != nil || path != s.cachePath || s.ctx == nil {
		return path, "", err
	}
	previous, ok := service.FromContext[adapter.CacheFile](s.ctx).(*cachefile.CacheFile)
	if !ok || previous.DB == nil {
		return path, "", fmt.Errorf("active cache database unavailable")
	}
	tx, err := previous.DB.Begin(false)
	if err != nil {
		return path, "", err
	}
	defer tx.Rollback()
	temp, err := os.CreateTemp(filepath.Dir(path), ".sing-box-cache-*")
	if err != nil {
		return path, "", err
	}
	staged = temp.Name()
	_, writeErr := tx.WriteTo(temp)
	closeErr := temp.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(staged)
		return path, "", errors.Join(writeErr, closeErr)
	}
	cache.Path = staged
	return path, staged, nil
}

// recycleOldBox waits for established connections before closing the old router.
func recycleOldBox(oldBox *box.Box, oldCancel context.CancelFunc, oldTracker *ConnTracker) {
	// Step 2: drain in-flight connections (best-effort).
	if oldTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if oldTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 3: hard-close everything.
	oldBox.Close()
	if oldCancel != nil {
		oldCancel()
	}
	nlog.Core().Debug("sing-box: old instance recycled")
}

// Reload replaces the instance when routing or outbounds change.
func (s *SingBox) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return fmt.Errorf("not running")
	}

	cfgMap := buildConfig(s.cfg, nodeConfig, users, tls, s.log3Enabled)
	outbounds, err := json.Marshal(cfgMap["outbounds"])
	if err != nil {
		return fmt.Errorf("marshal outbounds: %w", err)
	}
	routes, err := json.Marshal(cfgMap["route"])
	if err != nil {
		return fmt.Errorf("marshal routes: %w", err)
	}
	routingChanged := !bytes.Equal(s.routes, routes)
	dnsJSON, _ := json.Marshal(cfgMap["dns"])
	endpointsJSON, _ := json.Marshal(cfgMap["endpoints"])
	experimentalJSON, _ := json.Marshal(cfgMap["experimental"])
	// F-N-13-30: dns/endpoints/experimental cannot be applied by the
	// inbound hot-swap path; previously a change confined to those
	// sections was noted as applied and then skipped forever.
	auxChanged := !bytes.Equal(s.dnsJSON, dnsJSON) || !bytes.Equal(s.endpointsJSON, endpointsJSON) || !bytes.Equal(s.experimentalJSON, experimentalJSON)
	if routingChanged || auxChanged || !bytes.Equal(s.outbounds, outbounds) {
		if err := s.startLocked(nodeConfig, users, tls, cfgMap); err != nil {
			if routingChanged || auxChanged {
				return fmt.Errorf("reload sing-box routing: %w: %w", err, kernel.ErrReloadKeepsRunning)
			}
			return err
		}
		return nil
	}
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](s.ctx, data)
	if err != nil {
		return fmt.Errorf("parse options: %w", err)
	}

	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return fmt.Errorf("inbound manager not available")
	}

	router := service.FromContext[adapter.Router](s.ctx)
	if router == nil {
		return fmt.Errorf("router not available")
	}

	if err := s.removeEmptyAuthInboundLocked(users); err != nil {
		return err
	}

	nopFactory := singLog.NewNOPFactory()

	// Configuration hash check for inbound reconstruction. The decision
	// uses the canonical hash of the GENERATED config (canonical.go),
	// not the management-side spec hash: spec fields that do not reach
	// the generated config for this protocol, and user-list ordering,
	// must not count as changes — recreating an inbound closes its UDP
	// listener socket and kills every UDP association it carries
	// (N1-12-UDP-DRAIN UDP-0 finding).
	tlsChanged := !bytes.Equal(s.tls.CertPEM, tls.CertPEM) || !bytes.Equal(s.tls.KeyPEM, tls.KeyPEM)
	genHash, genHashOK := canonicalGeneratedHash(cfgMap)
	// M-04: when the hash is unavailable the config counts as changed —
	// an uncomputable hash must never enter the unchanged-skip path.
	configChanged := tlsChanged || s.nodeConfig == nil || !genHashOK || genHash != s.lastGenHash
	if !configChanged {
		// Fully effective no-op: the generated config is identical, so
		// no inbound is touched and no association is disturbed.
		s.reloadNoOps++
		nlog.Core().Info("sing-box reload skipped: generated config unchanged",
			"gen_hash", shortHash(genHash), "skips_total", s.reloadNoOps)
		s.updateTrackerUsersLocked(users)
		s.users = users
		s.nodeConfig = nodeConfig
		s.tls = tls
		return nil
	}

	for _, inb := range opts.Inbounds {
		tag := inb.Tag
		if !configChanged {
			if existing, ok := im.Get(tag); ok && existing.Type() == inb.Type {
				var err error
				switch v := existing.(type) {
				case adapter.UpdatableInbound[option.VMessUser]:
					if opts, ok := inb.Options.(*option.VMessInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.VLESSUser]:
					if opts, ok := inb.Options.(*option.VLESSInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.TrojanUser]:
					if opts, ok := inb.Options.(*option.TrojanInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.Hysteria2User]:
					if opts, ok := inb.Options.(*option.Hysteria2InboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableShadowsocksInbound:
					if opts, ok := inb.Options.(*option.ShadowsocksInboundOptions); ok {
						err = v.UpdateUsersByOptions(opts.Users)
					}
				case adapter.UpdatableInbound[option.TUICUser]:
					if opts, ok := inb.Options.(*option.TUICInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.AnyTLSUser]:
					if opts, ok := inb.Options.(*option.AnyTLSInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.MieruUser]:
					if opts, ok := inb.Options.(*option.MieruInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[auth.User]:
					switch opts := inb.Options.(type) {
					case *option.NaiveInboundOptions:
						err = v.UpdateUsers(opts.Users)
					case *option.SocksInboundOptions:
						err = v.UpdateUsers(opts.Users)
					case *option.HTTPMixedInboundOptions:
						err = v.UpdateUsers(opts.Users)
					}
				}
				if err == nil {
					continue
				}
				nlog.Core().Warn("incremental update failed, falling back to recreate", "tag", tag, "error", err)
			}
		}

		// Config mismatch or incremental update failure: Reconstruct Inbound.
		// Remove the existing inbound first so im.Create() can bind the same port.
		// im.Create() cannot atomically swap a TCP listener — it tries to start the
		// new socket before the old one is closed, causing "address already in use".
		// The brief listen gap (< 1 ms) is far less disruptive than a full restart.
		_ = im.Remove(tag) // ignore error when tag doesn't exist yet
		logger := nopFactory.NewLogger(fmt.Sprintf("inbound/%s[%s]", inb.Type, tag))
		if err := im.Create(s.ctx, router, logger, tag, inb.Type, inb.Options); err != nil {
			// F-N-13-34: the old inbound is already removed at this
			// point; a bare error return leaves the node with no
			// listener at all. Rebuild the whole instance from the
			// still-current (previous) spec so the old inbound comes
			// back, then report the original failure.
			if rerr := s.startLocked(s.nodeConfig, s.users, s.tls, buildConfig(s.cfg, s.nodeConfig, s.users, s.tls, s.log3Enabled)); rerr != nil {
				return fmt.Errorf("recreate inbound %s: %w (restore of previous instance also failed: %v)", tag, err, rerr)
			}
			return fmt.Errorf("recreate inbound %s: %w (previous instance restored)", tag, err)
		}
	}

	// F-N-13-33: an inbound whose tag disappeared from the new config
	// (protocol changed: tag is "<protocol>-in") was never removed and
	// kept listening with the old user set. Remove it explicitly.
	if s.nodeConfig != nil && s.nodeConfig.Protocol != nodeConfig.Protocol {
		oldTag := s.nodeConfig.Protocol + "-in"
		stillWanted := false
		for _, inb := range opts.Inbounds {
			if inb.Tag == oldTag {
				stillWanted = true
				break
			}
		}
		if !stillWanted {
			_ = im.Remove(oldTag)
		}
	}

	// Trackers remain registered on the Router (which survives ReloadUsers).
	// Only update the user map — do NOT re-register or traffic is double-counted.
	s.updateTrackerUsersLocked(users)

	nlog.Core().Debug("sing-box reloaded", "users", len(users))
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls
	s.noteAppliedGenHash(genHash, genHashOK)
	return nil
}

// updateTrackerUsersLocked revokes users from active and retiring generations.
func (s *SingBox) updateTrackerUsersLocked(users []model.UserSpec) {
	allowed := buildUserMap(users)
	if s.connTracker != nil {
		s.connTracker.SetUserMap(allowed)
	}
	for tracker, previous := range s.retiredTrackers {
		remaining := make(map[string]int, len(previous))
		for uuid, uid := range previous {
			if current, ok := allowed[uuid]; ok && current == uid {
				remaining[uuid] = uid
			}
		}
		tracker.SetUserMap(remaining)
		s.retiredTrackers[tracker] = remaining
	}
}

func (s *SingBox) Stop() {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.mu.Lock()
	s.stop()
	s.mu.Unlock()
	s.retiring.Wait()
}

func (s *SingBox) stop() {
	for tracker := range s.retiredTrackers {
		tracker.SetUserMap(nil)
		s.retiredTrackers[tracker] = nil
	}
	if s.box == nil {
		return
	}

	// Step 1: close all listen sockets so no new connections are accepted.
	// im.Close() sets m.started=false so the subsequent box.Close() call is a no-op
	// for inbounds (avoids double-close), but box.Close() still tears down routers
	// and outbounds.
	if im := service.FromContext[adapter.InboundManager](s.ctx); im != nil {
		_ = im.Close()
	}

	// Step 2: wait for in-flight connections to drain naturally (best-effort).
	if s.connTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if s.connTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 3: hard-close everything that is still open.
	s.box.Close()
	s.box = nil
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.ctx = nil
	s.connTracker = nil
}

func (s *SingBox) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box != nil
}

// connTrackerLocked returns the connTracker under a read-optimised lock.
func (s *SingBox) connTrackerSafe() *ConnTracker {
	s.mu.Lock()
	ct := s.connTracker
	s.mu.Unlock()
	return ct
}

// SetSpeedLimitFunc configures per-user bandwidth throttling.
func (s *SingBox) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.speedLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetSpeedLimitFunc(fn)
	}
}

// SetDeviceLimitFunc configures per-user device limit gate-keeping.
// Connections exceeding the limit are rejected at connect time.
func (s *SingBox) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetDeviceLimitFunc(fn)
	}
}

// UpdateGlobalDevices updates the global device state from panel (for multi-node).
func (s *SingBox) UpdateGlobalDevices(users map[int][]string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker != nil {
		s.connTracker.UpdateGlobalDevices(users)
	}
}

// ClearGlobalDevices clears the global device state (on WS disconnect).
func (s *SingBox) ClearGlobalDevices() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker != nil {
		s.connTracker.ClearGlobalDevices()
	}
}

// ─── User management (non-disruptive) ───────────────────────────────────────

// AddUsers hot-swaps users into running inbounds. Zero connection disruption.
func (s *SingBox) AddUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	existing := make(map[int]struct{}, len(s.users))
	for _, u := range s.users {
		existing[u.ID] = struct{}{}
	}
	var toAdd []model.UserSpec
	for _, u := range users {
		if _, dup := existing[u.ID]; !dup {
			toAdd = append(toAdd, u)
		}
	}
	if len(toAdd) == 0 {
		return 0, nil
	}

	merged := append(append([]model.UserSpec{}, s.users...), toAdd...)
	if err := s.reloadInboundsLocked(merged); err != nil {
		return 0, err
	}
	s.users = merged
	return len(toAdd), nil
}

// RemoveUsers hot-swaps users out of running inbounds. Zero connection disruption
// for remaining users.
func (s *SingBox) RemoveUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	removed := 0
	for _, u := range s.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		return 0, nil
	}

	if err := s.reloadInboundsLocked(kept); err != nil {
		return 0, err
	}
	s.users = kept
	return removed, nil
}

// UpdateUsers replaces the entire user set atomically via hot-swap.
func (s *SingBox) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, 0, fmt.Errorf("not running")
	}

	toAdd, toRemove := kernel.UserDiff(s.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits may have changed — update tracker map.
		s.updateTrackerUsersLocked(users)
		s.users = users
		return 0, 0, nil
	}

	if err = s.reloadInboundsLocked(users); err != nil {
		return 0, 0, err
	}
	s.users = users
	return
}

// Close the old listener with its authenticator intact. buildInbound omits
// its empty replacement, and a later non-empty update creates it again.
func (s *SingBox) removeEmptyAuthInboundLocked(users []model.UserSpec) error {
	if s.box == nil || !omitEmptyAuthInbound(s.nodeConfig, users) {
		return nil
	}
	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return fmt.Errorf("inbound manager not available")
	}
	tag := s.nodeConfig.Protocol + "-in"
	if _, exists := im.Get(tag); exists {
		if err := im.Remove(tag); err != nil {
			return fmt.Errorf("remove inbound %s for empty user set: %w", tag, err)
		}
	}
	return nil
}

// reloadInboundsLocked hot-swaps inbound users using UpdatableInbound.
// Must be called with s.mu held.
func (s *SingBox) reloadInboundsLocked(users []model.UserSpec) error {
	cfgMap := buildConfig(s.cfg, s.nodeConfig, users, s.tls, s.log3Enabled)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](s.ctx, data)
	if err != nil {
		return fmt.Errorf("parse options: %w", err)
	}

	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return fmt.Errorf("inbound manager not available")
	}

	router := service.FromContext[adapter.Router](s.ctx)
	if router == nil {
		return fmt.Errorf("router not available")
	}

	if err := s.removeEmptyAuthInboundLocked(users); err != nil {
		return err
	}

	nopFactory := singLog.NewNOPFactory()

	for _, inb := range opts.Inbounds {
		tag := inb.Tag
		if existing, ok := im.Get(tag); ok && existing.Type() == inb.Type {
			var err error
			matched := false
			switch v := existing.(type) {
			case adapter.UpdatableInbound[option.VMessUser]:
				if opts, ok := inb.Options.(*option.VMessInboundOptions); ok {
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.VLESSUser]:
				if opts, ok := inb.Options.(*option.VLESSInboundOptions); ok {
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.TrojanUser]:
				if opts, ok := inb.Options.(*option.TrojanInboundOptions); ok {
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.Hysteria2User]:
				if opts, ok := inb.Options.(*option.Hysteria2InboundOptions); ok {
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableShadowsocksInbound:
				if opts, ok := inb.Options.(*option.ShadowsocksInboundOptions); ok {
					matched = true
					err = v.UpdateUsersByOptions(opts.Users)
				}
			case adapter.UpdatableInbound[option.TUICUser]:
				if opts, ok := inb.Options.(*option.TUICInboundOptions); ok {
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.AnyTLSUser]:
				if opts, ok := inb.Options.(*option.AnyTLSInboundOptions); ok {
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.MieruUser]:
				if opts, ok := inb.Options.(*option.MieruInboundOptions); ok {
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[auth.User]:
				switch opts := inb.Options.(type) {
				case *option.NaiveInboundOptions:
					matched = true
					err = v.UpdateUsers(opts.Users)
				case *option.SocksInboundOptions:
					matched = true
					err = v.UpdateUsers(opts.Users)
				case *option.HTTPMixedInboundOptions:
					matched = true
					err = v.UpdateUsers(opts.Users)
				}
			}
			if err == nil && matched {
				continue
			}
			if err == nil {
				// F-N-13-38: no updatable case matched this inbound
				// type (or its options assertion failed) — that was
				// previously treated as success and the user change
				// silently never applied. Fall through to recreate.
				nlog.Core().Warn("no updatable handler for inbound type, recreating inbound", "tag", tag, "type", inb.Type)
			} else {
				nlog.Core().Warn("incremental update failed, recreating inbound", "tag", tag, "error", err)
			}
		}

		_ = im.Remove(tag)
		logger := nopFactory.NewLogger(fmt.Sprintf("inbound/%s[%s]", inb.Type, tag))
		if err := im.Create(s.ctx, router, logger, tag, inb.Type, inb.Options); err != nil {
			// F-N-13-34: old inbound already removed — rebuild the
			// whole instance from the previous spec so a listener
			// comes back instead of none.
			if rerr := s.startLocked(s.nodeConfig, s.users, s.tls, buildConfig(s.cfg, s.nodeConfig, s.users, s.tls, s.log3Enabled)); rerr != nil {
				return fmt.Errorf("recreate inbound %s: %w (restore of previous instance also failed: %v)", tag, err, rerr)
			}
			return fmt.Errorf("recreate inbound %s: %w (previous instance restored)", tag, err)
		}
	}

	s.updateTrackerUsersLocked(users)

	// F-N-13-31: record the config this hot-swap actually applied, or
	// a later Reload compares against a stale hash and can skip a
	// config that was never applied (or re-apply one that was).
	s.noteAppliedGenHash(canonicalGeneratedHash(cfgMap))

	nlog.Core().Debug("sing-box users hot-swapped", "users", len(users))
	return nil
}

// ─── Observability ──────────────────────────────────────────────────────────
func (s *SingBox) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker == nil {
		return s.traffic.totals(), nil, 0, nil
	}
	traffic, aliveIPs, connCount = s.connTracker.GetUserTraffic()
	return traffic, aliveIPs, connCount, nil
}

// CloseConnection force-closes a specific connection by its ID.
func (s *SingBox) CloseConnection(_ context.Context, connID string) error {
	ct := s.connTrackerSafe()
	if ct == nil {
		return fmt.Errorf("not running")
	}
	if !ct.CloseByID(connID) {
		nlog.Core().Debug("CloseConnection: connection not found (already closed?)", "id", connID)
	}
	return nil
}

// CloseUserConnections terminates all connections for a user UUID.
func (s *SingBox) CloseUserConnections(_ context.Context, uuid string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker != nil {
		s.connTracker.CloseByUUID(uuid)
	}
	for tracker := range s.retiredTrackers {
		tracker.CloseByUUID(uuid)
	}
	return nil
}

// buildUserMap creates a UUID→userID mapping used by ConnTracker to attribute
// connections to the correct user. All sing-box protocols use the user's UUID
// as the inbound name/username, so this covers every protocol.
func buildUserMap(users []model.UserSpec) map[string]int {
	m := make(map[string]int, len(users))
	for _, u := range users {
		m[u.UUID] = u.ID
	}
	return m
}
