package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

type schedRecordingKernel struct {
	*fakeKernel
	// mu guards the counters: Reload now runs on the (simulated)
	// event loop goroutine while the test goroutine observes, so the
	// recording double synchronizes its own bookkeeping. This is test
	// hygiene only — the F1 fix itself is the production delivery
	// channel in reload_sched.go; production apply state needs no
	// lock because only the event loop touches it.
	mu       sync.Mutex
	reloads  int
	lastPort int
	// appliedCh receives the reload count after each Reload.
	appliedCh chan int
}

func (k *schedRecordingKernel) Reload(nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	k.mu.Lock()
	k.reloads++
	if nc != nil {
		k.lastPort = nc.ServerPort
	}
	n := k.reloads
	k.mu.Unlock()
	if k.appliedCh != nil {
		k.appliedCh <- n
	}
	return nil
}

// stats returns the recorded counters under the same mutex Reload
// writes them with, so test assertions never race the event loop.
func (k *schedRecordingKernel) stats() (reloads, lastPort int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reloads, k.lastPort
}

// schedService returns a running service with a short debounce window
// and one already-applied config (port 1000, user 1/"uuid-a").
func schedService(t *testing.T) (*Service, *schedRecordingKernel) {
	t.Helper()
	k := &schedRecordingKernel{fakeKernel: &fakeKernel{running: true}, appliedCh: make(chan int, 16)}
	s := newTestService(k.fakeKernel)
	s.kernel = k
	s.cfg = &config.Config{}
	// 1s (not tens of ms): under -race on a loaded host the mid-window assertions
	// must comfortably finish before the timer can fire, or the
	// assertion reads themselves race the event-loop goroutine (F1).
	s.debounceWindow = time.Second
	// Mirror production: a single goroutine drains the debounced-apply
	// channel and executes applies, standing in for runEvents (F1 —
	// the timer goroutine only delivers, never executes).
	go func() {
		for pending := range s.debouncedApplyChannel() {
			s.handleDebouncedApply(pending)
		}
	}()
	base := &model.NodeSpec{Protocol: "vless", ServerPort: 1000}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	if s.applyConfig(context.Background(), base, computeConfigHash(base), users, nil) != configApplyApplied {
		t.Fatal("initial apply failed")
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("initial apply reloads = %d, want 1 (first apply is never debounced)", got)
	}
	// Drain the initial apply's completion signal so later waits only
	// observe applies they triggered.
	select {
	case <-k.appliedCh:
	default:
	}
	return s, k
}

func TestApplyConfigUnchangedSkipsReload(t *testing.T) {
	s, k := schedService(t)
	base := &model.NodeSpec{Protocol: "vless", ServerPort: 1000}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	for i := 0; i < 10; i++ {
		if s.applyConfig(context.Background(), base, computeConfigHash(base), users, nil) != configApplyApplied {
			t.Fatalf("unchanged apply %d rejected", i)
		}
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d after 10 unchanged applies, want 1 (zero replacements)", got)
	}
	if got := s.reloadSkippedUnchanged.Load(); got != 10 {
		t.Fatalf("skipped_unchanged = %d, want 10", got)
	}
}

func TestApplyConfigOrdinaryChangesCoalesce(t *testing.T) {
	s, k := schedService(t)
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	for _, port := range []int{1001, 1002, 1003} {
		candidate := &model.NodeSpec{Protocol: "vless", ServerPort: port}
		if s.applyConfig(context.Background(), candidate, computeConfigHash(candidate), users, nil) != configApplyQueued {
			t.Fatalf("ordinary apply for port %d rejected", port)
		}
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d inside the window, want 1 (debounced)", got)
	}
	// Wait for the coalesced apply's completion signal instead of
	// polling the counters: the receive synchronizes with the apply
	// executing on the event-loop goroutine (F1).
	select {
	case got := <-k.appliedCh:
		if got != 2 {
			t.Fatalf("coalesced apply was reload #%d, want 2 (one coalesced apply)", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("coalesced apply did not fire within 3s after the window")
	}
	if got, port := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after the window, want 2 (one coalesced apply)", got)
	} else if port != 1003 {
		t.Fatalf("coalesced apply used port %d, want the latest snapshot (1003)", port)
	}
	if got := s.reloadCoalesced.Load(); got != 2 {
		t.Fatalf("coalesced = %d, want 2", got)
	}
}

func TestApplyConfigCredentialRotationBypassesDebounce(t *testing.T) {
	s, k := schedService(t)
	ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 2001}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
		t.Fatal("ordinary apply rejected")
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatal("ordinary apply was not debounced")
	}
	// Same user ID, new UUID: a credential rotation must apply NOW and
	// must supersede the pending ordinary apply.
	rotated := []model.UserSpec{{ID: 1, UUID: "uuid-a-rotated"}}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), rotated, nil) != configApplyApplied {
		t.Fatal("rotation apply rejected")
	}
	if got, _ := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after rotation, want 2 (immediate security apply)", got)
	}
	if got := s.reloadSecurityBypass.Load(); got != 1 {
		t.Fatalf("security_bypass = %d, want 1", got)
	}
	if s.pendingApply != nil {
		t.Fatal("pending ordinary apply survived the security apply")
	}
	time.Sleep(1250 * time.Millisecond)
	if got, _ := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after window, want 2 (pending was superseded, not fired)", got)
	}
}

// stubCertManager is a certificateManager with test-controlled TLS
// material, for exercising the TLS-rotation branch of the security
// classifier (acceptance follow-up: that branch had no dedicated test).
type stubCertManager struct {
	tls kernel.TLSCert
}

func (m *stubCertManager) Start(context.Context) error { return nil }
func (m *stubCertManager) Stop()                       {}
func (m *stubCertManager) Reconfigure(context.Context, config.CertConfig) (bool, error) {
	return false, nil
}
func (m *stubCertManager) HasCert() bool           { return len(m.tls.CertPEM) > 0 }
func (m *stubCertManager) TLSCert() kernel.TLSCert { return m.tls }
func (m *stubCertManager) PendingRenewal() uint64  { return 0 }
func (m *stubCertManager) ConfirmRenewal(uint64)   {}

var _ certificateManager = (*stubCertManager)(nil)

func TestApplyConfigTLSRotationBypassesDebounce(t *testing.T) {
	s, k := schedService(t)
	stub := &stubCertManager{tls: kernel.TLSCert{CertPEM: []byte("cert-v1"), KeyPEM: []byte("key-v1")}}
	s.cert = stub
	s.lastTLSHash = tlsMaterialHash(stub.tls)
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}

	// Same material as last applied: not security-sensitive, even
	// with no user set to compare.
	if s.isSecuritySensitiveApply(nil) {
		t.Fatal("unchanged TLS material classified as security-sensitive")
	}
	// An ordinary change is debounced while the material is unchanged.
	ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 3001}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
		t.Fatal("ordinary apply rejected")
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatal("ordinary apply was not debounced")
	}

	// Rotate the TLS material: the classifier must flag it, and the
	// apply must take effect immediately, superseding the pending
	// ordinary apply.
	stub.tls = kernel.TLSCert{CertPEM: []byte("cert-v2"), KeyPEM: []byte("key-v1")}
	if !s.isSecuritySensitiveApply(nil) {
		t.Fatal("TLS rotation not classified as security-sensitive")
	}
	if s.applyConfig(context.Background(), ordinary, computeConfigHash(ordinary), users, nil) != configApplyApplied {
		t.Fatal("TLS rotation apply rejected")
	}
	if got, _ := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after TLS rotation, want 2 (immediate security apply)", got)
	}
	if got := s.reloadSecurityBypass.Load(); got != 1 {
		t.Fatalf("security_bypass = %d, want 1", got)
	}
	if s.pendingApply != nil {
		t.Fatal("pending ordinary apply survived the TLS rotation apply")
	}
	time.Sleep(1250 * time.Millisecond)
	if got, _ := k.stats(); got != 2 {
		t.Fatalf("reloads = %d after window, want 2 (pending was superseded, not fired)", got)
	}
}

func TestSecurityClassifier(t *testing.T) {
	s, _ := schedService(t)
	cases := []struct {
		name  string
		users []model.UserSpec
		want  bool
	}{
		{"nil users", nil, false},
		{"same set", []model.UserSpec{{ID: 1, UUID: "uuid-a"}}, false},
		{"user added", []model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 2, UUID: "uuid-b"}}, false},
		{"user revoked", []model.UserSpec{}, true},
		{"uuid rotated", []model.UserSpec{{ID: 1, UUID: "uuid-new"}}, true},
	}
	for _, tc := range cases {
		if got := s.isSecuritySensitiveApply(tc.users); got != tc.want {
			t.Errorf("%s: isSecuritySensitiveApply = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestDebouncedStaleSnapshotDroppedAfterSecurityApply is the LOG-1-R1
// M-01 barrier test. It deterministically stages the exact interleaving
// the epoch gate closes: the debounce timer has already taken the
// ordinary snapshot out of the pending slot (so cancelPendingApply can
// no longer drain it) when a security apply — here a full revocation —
// lands and takes effect. When the in-flight snapshot is then delivered
// to the event loop, it must be dropped by the epoch check: applying it
// would resurrect the revoked user.
func TestDebouncedStaleSnapshotDroppedAfterSecurityApply(t *testing.T) {
	s, k := schedService(t)
	ctx := context.Background()
	ordinary := &model.NodeSpec{Protocol: "vless", ServerPort: 2001}
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}
	if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), users, nil) != configApplyQueued {
		t.Fatal("ordinary apply rejected")
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatal("ordinary apply was not debounced")
	}

	// Stage the race: the timer takes the snapshot out of the slot
	// (firePendingApply's first half) but has not delivered it yet.
	s.applyMu.Lock()
	inFlight := s.pendingApply
	s.pendingApply = nil
	if s.applyTimer != nil {
		s.applyTimer.Stop()
		s.applyTimer = nil
	}
	s.applyMu.Unlock()
	if inFlight == nil {
		t.Fatal("no pending snapshot to stage")
	}

	// The security apply lands while the snapshot is in flight: the
	// only user is revoked, effective immediately.
	if s.applyConfig(ctx, ordinary, computeConfigHash(ordinary), []model.UserSpec{}, nil) != configApplyApplied {
		t.Fatal("revocation apply rejected")
	}
	if len(s.appliedState.Users) != 0 {
		t.Fatalf("revocation did not take effect: applied users = %v", s.appliedState.Users)
	}

	// The in-flight snapshot now reaches the event loop. It must be
	// dropped as stale, never applied over the revocation.
	s.handleDebouncedApply(inFlight)
	if got := s.reloadStaleDropped.Load(); got != 1 {
		t.Fatalf("stale_dropped = %d, want 1", got)
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d, want 1 (stale snapshot must not reload the kernel)", got)
	}
	if len(s.appliedState.Users) != 0 {
		t.Fatalf("stale snapshot resurrected the revoked user: %v", s.appliedState.Users)
	}
}

// TestFirePendingApplyIgnoresStaleTimerEpoch is the second half of the
// M-01 gate: a timer armed for an older epoch must not take the NEWER
// pending snapshot out of the slot when it fires late. It re-arms a
// timer for the current pending instead, and that pending is then
// delivered and applied normally.
func TestFirePendingApplyIgnoresStaleTimerEpoch(t *testing.T) {
	s, k := schedService(t)
	ctx := context.Background()
	users := []model.UserSpec{{ID: 1, UUID: "uuid-a"}}

	first := &model.NodeSpec{Protocol: "vless", ServerPort: 2101}
	if s.applyConfig(ctx, first, computeConfigHash(first), users, nil) != configApplyQueued {
		t.Fatal("first ordinary apply rejected")
	}
	s.applyMu.Lock()
	staleEpoch := s.pendingApply.epoch
	s.applyMu.Unlock()

	second := &model.NodeSpec{Protocol: "vless", ServerPort: 2102}
	if s.applyConfig(ctx, second, computeConfigHash(second), users, nil) != configApplyQueued {
		t.Fatal("second ordinary apply rejected")
	}

	// The old timer fires late: it must leave the newer pending in
	// place and deliver nothing.
	s.firePendingApply(staleEpoch)
	s.applyMu.Lock()
	pending := s.pendingApply
	s.applyMu.Unlock()
	if pending == nil {
		t.Fatal("stale timer consumed the newer pending snapshot")
	}
	if pending.candidate.ServerPort != 2102 {
		t.Fatalf("pending snapshot port = %d, want the newer 2102", pending.candidate.ServerPort)
	}
	if got, _ := k.stats(); got != 1 {
		t.Fatalf("reloads = %d after stale timer, want 1 (nothing delivered)", got)
	}

	// The re-armed timer delivers the newer snapshot within its window.
	select {
	case got := <-k.appliedCh:
		if got != 2 {
			t.Fatalf("delivered apply was reload #%d, want 2", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("newer pending was stranded after the stale timer fired")
	}
	if _, port := k.stats(); port != 2102 {
		t.Fatalf("applied port = %d, want 2102", port)
	}
}
