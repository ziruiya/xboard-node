package singbox

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

// G1-R1 P0-01 (sing-box leg): ONE already-established tracked
// connection must follow the full governance lifecycle —
// unlimited → 102400 B/s → plan rate → unlimited — without being
// recreated, because the limiter is now resolved per operation
// instead of captured at setup.
func TestTrackedConn_GovernanceLifecycleOnExistingConnection(t *testing.T) {
	l := limiter.New()
	st := limiter.NewSpeedTracker(l)
	tracker := NewConnTracker(0)
	tracker.SetSpeedLimitFunc(st.GetLimiter)

	setUsers := func(users []model.UserSpec) {
		l.UpdateUsers(users)
		st.UpdateBuckets()
	}
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})

	// The connection is established while the user is unlimited.
	conn := &trackedConn{
		Conn:    &testConn{},
		tracker: tracker,
		uuid:    "u-7",
		userID:  7,
		ctx:     context.Background(),
	}
	if lim := conn.currentLimiter(); lim != nil {
		t.Fatalf("unlimited user: currentLimiter = %v, want nil", lim)
	}
	var counted atomic.Int64
	countFn := conn.makeCountFunc(&counted, true)
	countFn(4096) // must not block: no limiter in force
	if counted.Load() != 4096 {
		t.Fatalf("counted = %d, want 4096", counted.Load())
	}

	// Governance activates mid-connection: the SAME connection and
	// the SAME CountFunc (both created before activation) must now
	// throttle at 102400 B/s.
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimitBps: 102400}})
	lim := conn.currentLimiter()
	if lim == nil || int64(lim.Limit()) != 102400 {
		t.Fatalf("governed: currentLimiter = %v, want limit 102400", lim)
	}
	// First burst is instant; the next 102400 bytes take ~1s.
	countFn(102400)
	start := time.Now()
	countFn(102400)
	if elapsed := time.Since(start); elapsed < 700*time.Millisecond {
		t.Errorf("existing connection not throttled after activation: 102400 bytes paced in %v", elapsed)
	}
	if counted.Load() != 4096+204800 {
		t.Errorf("counted = %d, want %d (counting must stay complete)", counted.Load(), 4096+204800)
	}

	// Governance releases to a limited plan: same connection follows
	// the plan rate via the reused bucket object.
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimit: 100}})
	if lim := conn.currentLimiter(); lim == nil || int64(lim.Limit()) != 12_500_000 {
		t.Errorf("released-to-plan: currentLimiter = %v, want limit 12500000", lim)
	}

	// Full release: the same connection is unlimited again.
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})
	if lim := conn.currentLimiter(); lim != nil {
		t.Errorf("fully released: currentLimiter = %v, want nil", lim)
	}
	start = time.Now()
	countFn(1 << 20)
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Errorf("released connection still throttled: 1MiB count took %v", elapsed)
	}
}

// G1-R1 P0-04: a single count larger than the bucket burst must be
// paced in chunks — never an invalid (infinite) reservation, never a
// hang, never dropped bytes.
func TestWaitForTokens_OverBurstRequestIsChunked(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(20000), 20000) // burst 20000

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- waitForTokens(context.Background(), lim, 60000) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("waitForTokens(60000 @ burst 20000): %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("waitForTokens hung on an over-burst request (P0-04 regression)")
	}
	// 60000 tokens at 20000/s with a 20000-token burst: the first
	// chunk is instant, the remaining 40000 tokens need ~2s of
	// accrual — completion far earlier would mean the limiter was
	// bypassed, far later (or never) means it deadlocked.
	if elapsed := time.Since(start); elapsed < 1500*time.Millisecond {
		t.Errorf("over-burst request completed in %v — limiter bypassed", elapsed)
	}
}

// G1-R2 P0-04-R1: the burst can shrink mid-wait (governance
// activation lowers limit AND burst). waitForTokens must re-chunk
// against the current burst and keep pacing — the R1 version read
// the burst once and returned the over-burst WaitN error, silently
// abandoning the remaining pacing.
func TestWaitForTokens_BurstShrinksMidWait(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(400000), 400000)
	// Drain the initial burst so the measured call must pace.
	if err := waitForTokens(context.Background(), lim, 400000); err != nil {
		t.Fatalf("drain: %v", err)
	}
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- waitForTokens(context.Background(), lim, 800000) }()
	// Governance-style shrink while the wait is in flight.
	time.Sleep(150 * time.Millisecond)
	lim.SetBurst(50000)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("wait after mid-wait burst shrink: %v (pacing must not be abandoned)", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("waitForTokens hung after burst shrink")
	}
	// 800000 tokens at 400000/s ≈ 2s of pacing in total.
	if elapsed := time.Since(start); elapsed < 1600*time.Millisecond {
		t.Errorf("paced 800000 tokens in %v — limiter bypassed after shrink", elapsed)
	}
}

// G1-R2 P0-04-R1: trackedConn.Write must deliver the FULL buffer in
// burst-sized chunks — never a short count with a nil error.
func TestTrackedConn_WriteCompletesOverBurst(t *testing.T) {
	tracker := NewConnTracker(0)
	shared := rate.NewLimiter(rate.Limit(10_000_000), 65536)
	tracker.SetSpeedLimitFunc(func(string) *rate.Limiter { return shared })
	base := &testConn{}
	conn := &trackedConn{Conn: base, tracker: tracker, uuid: "u", ctx: context.Background()}

	n, err := conn.Write(make([]byte, 200000))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 200000 {
		t.Errorf("Write returned %d, want 200000 (full buffer)", n)
	}
	total := 0
	for _, w := range base.writes {
		total += len(w)
	}
	if total != 200000 {
		t.Errorf("underlying conn received %d bytes, want 200000", total)
	}
}

// G1-R2 P0-04-R1: the standalone RateLimitedWriter has the same
// full-write obligation.
func TestRateLimitedWriter_WriteCompletesOverBurst(t *testing.T) {
	sink := &bytes.Buffer{}
	w := &RateLimitedWriter{
		writer:  sink,
		limiter: rate.NewLimiter(rate.Limit(10_000_000), 65536),
		ctx:     context.Background(),
	}
	n, err := w.Write(make([]byte, 200000))
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 200000 || sink.Len() != 200000 {
		t.Errorf("Write = (%d, sink %d), want (200000, 200000)", n, sink.Len())
	}
}

// G1-R1 P0-04: chunked waiting honours context cancellation promptly.
func TestWaitForTokens_ContextCancel(t *testing.T) {
	lim := rate.NewLimiter(rate.Limit(20000), 20000)
	if err := waitForTokens(context.Background(), lim, 20000); err != nil {
		t.Fatalf("drain burst: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := waitForTokens(ctx, lim, 60000)
	if err == nil {
		t.Fatal("expected context error, got nil")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("cancellation took %v, want prompt return", elapsed)
	}
}
