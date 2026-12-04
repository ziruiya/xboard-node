package xray

import (
	"context"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
)

type countingBufWriter struct{ bytes int64 }

func (w *countingBufWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.bytes += int64(mb.Len())
	buf.ReleaseMulti(mb)
	return nil
}

// G1-R2 P0-01-R1 (xray leg, real consumer path): GPT's R1 residual
// asked for evidence against the REAL patched dispatcher writer, not
// just the manager's pointer. This test reproduces
// applyBandwidthLimit faithfully: the limiter is fetched from the
// bandwidth manager ONCE (as at dispatch), wrapped into the fork's
// actual dispatcher.RateLimitWriter, and every byte then flows
// through that writer's own WaitN pacing across the whole
// governance lifecycle on the SAME writer object.
func TestRateLimitWriter_RealDispatcherPathFollowsGovernance(t *testing.T) {
	l := limiter.New()
	st := limiter.NewSpeedTracker(l)
	bm := featurebandwidth.New()
	email := userEmail(7)
	sink := &countingBufWriter{}

	setUsers := func(users []model.UserSpec) {
		l.UpdateUsers(users)
		st.UpdateBuckets()
		bm.SetUserLimiter(email, st.StableLimiter("u-7"))
	}
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})

	// Dispatch-time wrap, exactly as applyBandwidthLimit does it:
	// a nil limiter would leave the writer unwrapped; the stable
	// handle is non-nil, so the connection IS wrapped from birth.
	lim := bm.GetUserLimiter(email)
	if lim == nil {
		t.Fatal("stable mode must yield a limiter at dispatch even while unlimited")
	}
	writer := &dispatcher.RateLimitWriter{Writer: sink, Limiter: lim, Context: context.Background()}

	write := func(n int) time.Duration {
		var mb buf.MultiBuffer
		for remaining := n; remaining > 0; {
			chunk := remaining
			if chunk > 8192 {
				chunk = 8192
			}
			b := buf.New()
			if _, err := b.Write(make([]byte, chunk)); err != nil {
				t.Fatalf("buffer write: %v", err)
			}
			mb = append(mb, b)
			remaining -= chunk
		}
		start := time.Now()
		if err := writer.WriteMultiBuffer(mb); err != nil {
			t.Fatalf("WriteMultiBuffer(%d): %v", n, err)
		}
		return time.Since(start)
	}

	// Unlimited: no pacing.
	if d := write(65536); d > 300*time.Millisecond {
		t.Errorf("unlimited write paced for %v, want instant", d)
	}

	// Governance activates: the SAME writer now paces at 102400.
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimitBps: 102400}})
	write(102400) // burst: instant
	if d := write(102400); d < 700*time.Millisecond {
		t.Errorf("governed write of 102400 paced only %v — existing writer not throttled", d)
	}

	// Release to the plan rate, then full release: pacing lifts on
	// the same writer.
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7", SpeedLimit: 100}})
	if d := write(102400); d > 300*time.Millisecond {
		t.Errorf("plan-rate write paced for %v, want ~instant at 100 Mbps", d)
	}
	setUsers([]model.UserSpec{{ID: 7, UUID: "u-7"}})
	if d := write(102400); d > 300*time.Millisecond {
		t.Errorf("released write paced for %v, want instant", d)
	}

	want := int64(65536 + 102400*4)
	if sink.bytes != want {
		t.Errorf("sink received %d bytes, want %d (no byte may be lost to pacing)", sink.bytes, want)
	}
}
