package limiter

import (
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
)

// SB-GOV G1: the governance speed_limit_bps field (bytes/sec) takes
// precedence over the legacy Mbps field when building token buckets.
func TestSpeedTracker_BpsPrecedenceAndRate(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	users := []model.UserSpec{
		// Plan says 100 Mbps, governance says 102400 B/s: bps wins.
		{ID: 1, UUID: "gov", SpeedLimit: 100, SpeedLimitBps: 102400},
		// Governance only, plan unlimited.
		{ID: 2, UUID: "govonly", SpeedLimit: 0, SpeedLimitBps: 102400},
		// Legacy Mbps only: unchanged conversion.
		{ID: 3, UUID: "legacy", SpeedLimit: 8},
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()

	gov := st.GetLimiter("gov")
	if gov == nil {
		t.Fatal("expected bucket for governed user")
	}
	if float64(gov.Limit()) != 102400 {
		t.Errorf("governed rate: got %v, want 102400", float64(gov.Limit()))
	}
	// Burst = max(bps, 64KiB) = 102400.
	if gov.Burst() != 102400 {
		t.Errorf("governed burst: got %v, want 102400", gov.Burst())
	}
	// Sustained-rate proof without sleeping: the first burst-sized
	// reservation is instant (burst covers it); the next one at the
	// same instant must wait ~1s (102400 tokens at 102400/s), the one
	// after ~2s — i.e. the sustained rate really is 102400 B/s.
	t0 := time.Now()
	if d := gov.ReserveN(t0, 102400).DelayFrom(t0); d != 0 {
		t.Errorf("first burst reservation delay: got %v, want 0", d)
	}
	if d := gov.ReserveN(t0, 102400).DelayFrom(t0); d < 900*time.Millisecond || d > 1100*time.Millisecond {
		t.Errorf("second burst reservation delay: got %v, want ~1s", d)
	}
	if d := gov.ReserveN(t0, 102400).DelayFrom(t0); d < 1900*time.Millisecond || d > 2100*time.Millisecond {
		t.Errorf("third burst reservation delay: got %v, want ~2s", d)
	}

	govOnly := st.GetLimiter("govonly")
	if govOnly == nil || float64(govOnly.Limit()) != 102400 {
		t.Errorf("gov-only user: got %v, want limit 102400", govOnly)
	}

	legacy := st.GetLimiter("legacy")
	if legacy == nil || float64(legacy.Limit()) != 1000000 {
		t.Errorf("legacy user: got %v, want limit 1000000", legacy)
	}

	if got := st.BpsLimitedUserCount(); got != 2 {
		t.Errorf("BpsLimitedUserCount: got %d, want 2", got)
	}
}

// Governance release: when the panel stops sending speed_limit_bps
// (and the plan is unlimited), the bucket must disappear; when the
// plan still limits, the bucket falls back to the Mbps rate. The
// bucket object itself is reused, not rebuilt.
func TestSpeedTracker_BpsReleaseAndFallback(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 4, SpeedLimitBps: 102400}})
	st.UpdateBuckets()
	bucket := st.GetLimiter("u1")
	if bucket == nil || float64(bucket.Limit()) != 102400 {
		t.Fatalf("setup: got %v, want limit 102400", bucket)
	}

	// Governance released, plan 4 Mbps remains: same bucket, Mbps rate.
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 4}})
	st.UpdateBuckets()
	after := st.GetLimiter("u1")
	if after != bucket {
		t.Error("bucket must be reused across governance release, not rebuilt")
	}
	if float64(after.Limit()) != 500000 {
		t.Errorf("fallback rate: got %v, want 500000", float64(after.Limit()))
	}
	if got := st.BpsLimitedUserCount(); got != 0 {
		t.Errorf("BpsLimitedUserCount after release: got %d, want 0", got)
	}

	// Fully unlimited now: bucket removed.
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u1"}})
	st.UpdateBuckets()
	if st.GetLimiter("u1") != nil {
		t.Error("expected no bucket after full release")
	}
}
