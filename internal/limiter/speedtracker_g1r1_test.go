package limiter

import (
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

// G1-R1 P1-01: a bucket lazily created AFTER a governance state has
// been committed must be created at the committed rate — the old
// read-spec → unlock → create → insert sequence could register a
// stale-rate bucket after UpdateBuckets had already run.
func TestGetLimiter_CreatesAtCommittedRate(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	// Governance state committed before any connection asks for a
	// bucket (buckets are lazy, so UpdateBuckets has nothing to fix).
	l.UpdateUsers([]model.UserSpec{
		{ID: 1, UUID: "u", SpeedLimit: 100, SpeedLimitBps: 102400},
	})
	st.UpdateBuckets()

	lim := st.GetLimiter("u")
	if lim == nil {
		t.Fatal("expected a bucket for the governed user")
	}
	if got := int64(lim.Limit()); got != 102400 {
		t.Errorf("lazy-created bucket rate: got %d, want 102400 (committed governance rate)", got)
	}

	// And the reverse: after release is committed, no bucket may be
	// (re)created for the user.
	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u"}})
	st.UpdateBuckets()
	if lim := st.GetLimiter("u"); lim != nil {
		t.Errorf("after committed release, GetLimiter = %v, want nil", lim)
	}
}

// G1-R1 P1-01 race hammer: concurrent lazy creation and bucket syncs
// must converge on the last committed spec (run with -race).
func TestGetLimiter_ConcurrentWithUpdateBuckets(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)
	gov := []model.UserSpec{{ID: 1, UUID: "u", SpeedLimitBps: 102400}}
	plan := []model.UserSpec{{ID: 1, UUID: "u", SpeedLimit: 100}}

	stop := time.Now().Add(300 * time.Millisecond)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for time.Now().Before(stop) {
				if i%2 == 0 {
					_ = st.GetLimiter("u")
				} else {
					_ = st.StableLimiter("u")
				}
			}
		}(i)
	}
	flip := false
	for time.Now().Before(stop) {
		if flip {
			l.UpdateUsers(gov)
		} else {
			l.UpdateUsers(plan)
		}
		st.UpdateBuckets()
		flip = !flip
	}
	wg.Wait()

	// Final committed state: governance. Both views must agree.
	l.UpdateUsers(gov)
	st.UpdateBuckets()
	if lim := st.GetLimiter("u"); lim == nil || int64(lim.Limit()) != 102400 {
		t.Errorf("final bucket = %v, want limit 102400", lim)
	}
	if h := st.StableLimiter("u"); h == nil || int64(h.Limit()) != 102400 {
		t.Errorf("final handle = %v, want limit 102400", h)
	}
}

// G1-R1 P0-01 (handle semantics): the stable handle is the SAME object
// across every governance transition and its limit mirrors the current
// spec — Inf while unlimited, governance bps while limited, plan rate
// after release to a limited plan, Inf after full release.
func TestStableLimiter_TransitionsOnSameObject(t *testing.T) {
	l := New()
	st := NewSpeedTracker(l)

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u"}})
	st.UpdateBuckets()
	h := st.StableLimiter("u")
	if h == nil {
		t.Fatal("stable handle must exist for a known user")
	}
	if h.Limit() != rate.Inf {
		t.Errorf("unlimited user handle limit: got %v, want +Inf", h.Limit())
	}

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u", SpeedLimitBps: 102400}})
	st.UpdateBuckets()
	if st.StableLimiter("u") != h {
		t.Fatal("stable handle object changed across governance activation")
	}
	if got := int64(h.Limit()); got != 102400 {
		t.Errorf("governed handle limit: got %d, want 102400", got)
	}

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u", SpeedLimit: 100}})
	st.UpdateBuckets()
	if got := int64(h.Limit()); got != 12_500_000 {
		t.Errorf("released-to-plan handle limit: got %d, want 12500000", got)
	}

	l.UpdateUsers([]model.UserSpec{{ID: 1, UUID: "u"}})
	st.UpdateBuckets()
	if h.Limit() != rate.Inf {
		t.Errorf("fully released handle limit: got %v, want +Inf", h.Limit())
	}

	if got := st.StableLimiter("unknown"); got != nil {
		t.Errorf("unknown user handle: got %v, want nil", got)
	}
}
