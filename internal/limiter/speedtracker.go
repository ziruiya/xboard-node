package limiter

import (
	"sync"
	"sync/atomic"

	"github.com/cedar2025/xboard-node/internal/model"
	"golang.org/x/time/rate"
)

// SpeedTrackerLogCallback is called when bucket updates occur.
type SpeedTrackerLogCallback func(msg string)

// SpeedTracker manages per-user token-bucket rate limiters.
// It does NOT wrap connections itself — instead, ConnTracker consults it
// via GetLimiter to embed rate limiting in the same tracked connection
// wrapper that does byte counting.
type SpeedTracker struct {
	limiter  *Limiter
	mu       sync.RWMutex
	buckets  map[int]*rate.Limiter // userID → shared rate limiter
	handles  map[int]*rate.Limiter // userID → stable handle (never replaced; limit mirrors current spec, Inf = unlimited)
	uuidMap  map[string]int        // UUID → userID
	bpsUsers map[int]struct{}      // userIDs governed via speed_limit_bps

	// Fast-path: when no users have a speed limit, GetLimiter returns nil
	// immediately without any map lookup.
	hasLimits atomic.Bool

	// Optional callback for logging
	logFunc SpeedTrackerLogCallback
}

// NewSpeedTracker creates a bucket manager for per-user bandwidth throttling.
func NewSpeedTracker(l *Limiter) *SpeedTracker {
	return &SpeedTracker{
		limiter:  l,
		buckets:  make(map[int]*rate.Limiter),
		handles:  make(map[int]*rate.Limiter),
		uuidMap:  make(map[string]int),
		bpsUsers: make(map[int]struct{}),
	}
}

// SetLogCallback sets the logging callback.
func (t *SpeedTracker) SetLogCallback(f SpeedTrackerLogCallback) {
	t.logFunc = f
}

// UpdateBuckets updates the UUID→userID mapping and syncs existing limiters.
func (t *SpeedTracker) UpdateBuckets() {
	currentUsers := make([]model.UserSpec, 0, 32)
	t.limiter.mu.RLock()
	for _, u := range t.limiter.users {
		currentUsers = append(currentUsers, u)
	}
	t.limiter.mu.RUnlock()

	func() {
		t.mu.Lock()
		defer t.mu.Unlock()

		newUUIDMap := make(map[string]int, len(currentUsers))
		activeIDs := make(map[int]struct{}, len(currentUsers))
		newBpsUsers := make(map[int]struct{})

		for _, user := range currentUsers {
			activeIDs[user.ID] = struct{}{}
			if user.UUID != "" {
				newUUIDMap[user.UUID] = user.ID
			}

			// Update existing limiter if speed changed. The
			// governance bps field wins over the Mbps field
			// (EffectiveSpeedBps); the bucket itself is reused,
			// never rebuilt.
			if lim, ok := t.buckets[user.ID]; ok {
				if bytesPerSec := user.EffectiveSpeedBps(); bytesPerSec > 0 {
					lim.SetLimit(rate.Limit(bytesPerSec))
					lim.SetBurst(bucketBurst(bytesPerSec))
				} else {
					delete(t.buckets, user.ID)
				}
			}
			// Stable handles mirror the current spec on the SAME
			// object, so pointer-capturing consumers (xray
			// dispatcher) observe governance transitions —
			// including unlimited → limited and back — on
			// already-established connections (G1-R1 P0-01).
			if h, ok := t.handles[user.ID]; ok {
				applyHandleLimit(h, user.EffectiveSpeedBps())
			}
			if user.SpeedLimitBps > 0 {
				newBpsUsers[user.ID] = struct{}{}
			}
		}

		// Clean up buckets for removed users
		for id := range t.buckets {
			if _, ok := activeIDs[id]; !ok {
				delete(t.buckets, id)
			}
		}
		// Removed users' handles go unlimited before being dropped:
		// a still-referenced handle must never keep throttling a
		// user who no longer exists.
		for id, h := range t.handles {
			if _, ok := activeIDs[id]; !ok {
				applyHandleLimit(h, 0)
				delete(t.handles, id)
			}
		}

		t.uuidMap = newUUIDMap
		t.bpsUsers = newBpsUsers
		t.hasLimits.Store(len(t.buckets) > 0)
	}()

	if t.logFunc != nil {
		t.logFunc("buckets updated")
	}
}

// bucketBurst is the single burst rule for governance/plan buckets:
// at least one second of traffic, at least 64KiB, and never more than
// four seconds of traffic.
func bucketBurst(bytesPerSec int64) int {
	burst := int(bytesPerSec)
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	if cap4s := int(bytesPerSec) * 4; cap4s > 64*1024 && burst > cap4s {
		burst = cap4s
	}
	return burst
}

// GetLimiter returns the rate limiter for the given user UUID, or nil if
// no limit applies. Creates limiter on-demand if not exists.
// Thread-safe.
//
// G1-R1 P1-01: the spec read, bucket creation and map insertion happen
// under ONE hold of t.mu. A concurrent UpdateBuckets either published
// its spec before this call reads it (the bucket is then created at the
// new rate) or runs after the insertion (and corrects the bucket via
// SetLimit). A bucket created from a stale spec can therefore never be
// registered after the new state has been committed.
func (t *SpeedTracker) GetLimiter(user string) *rate.Limiter {
	t.mu.Lock()
	defer t.mu.Unlock()
	uid, exists := t.uuidMap[user]
	if !exists {
		return nil
	}
	if lim, ok := t.buckets[uid]; ok {
		return lim
	}

	// Read the CURRENT spec while holding the bucket lock.
	t.limiter.mu.RLock()
	u, userExists := t.limiter.users[uid]
	t.limiter.mu.RUnlock()
	if !userExists {
		return nil
	}
	bytesPerSec := u.EffectiveSpeedBps()
	if bytesPerSec <= 0 {
		return nil
	}

	lim := rate.NewLimiter(rate.Limit(bytesPerSec), bucketBurst(bytesPerSec))
	t.buckets[uid] = lim
	t.hasLimits.Store(true)
	return lim
}

// applyHandleLimit drives a stable handle to the given effective rate;
// 0 means unlimited (rate.Inf — token checks always pass immediately).
// The unlimited burst is a large finite constant: converting rate.Inf
// to int is undefined, and an Inf limiter never waits regardless.
func applyHandleLimit(h *rate.Limiter, bytesPerSec int64) {
	if bytesPerSec > 0 {
		h.SetLimit(rate.Limit(bytesPerSec))
		h.SetBurst(bucketBurst(bytesPerSec))
		return
	}
	h.SetLimit(rate.Inf)
	h.SetBurst(1 << 30)
}

// StableLimiter returns a persistent per-user limiter handle whose
// limit always mirrors the user's CURRENT effective speed (rate.Inf
// while unlimited). The handle object is created once per user and
// never replaced or deleted while the user exists, so a consumer that
// captures the pointer a single time — the xray dispatcher wraps each
// connection's writer with the limiter current at dispatch — still
// observes every later governance transition (unlimited → limited →
// plan → unlimited) on that same object (G1-R1 P0-01, xray leg).
// Returns nil for unknown users.
func (t *SpeedTracker) StableLimiter(user string) *rate.Limiter {
	t.mu.Lock()
	defer t.mu.Unlock()
	uid, exists := t.uuidMap[user]
	if !exists {
		return nil
	}
	if h, ok := t.handles[uid]; ok {
		return h
	}
	t.limiter.mu.RLock()
	u, userExists := t.limiter.users[uid]
	t.limiter.mu.RUnlock()
	var bytesPerSec int64
	if userExists {
		bytesPerSec = u.EffectiveSpeedBps()
	}
	h := rate.NewLimiter(rate.Inf, 1<<30)
	applyHandleLimit(h, bytesPerSec)
	t.handles[uid] = h
	return h
}

// HasLimits returns true if any user currently has a speed limit configured.
func (t *SpeedTracker) HasLimits() bool {
	return t.hasLimits.Load()
}

// BpsLimitedUserCount returns the number of users whose current spec
// carries a governance speed_limit_bps value (SB-GOV G1 capability
// signal reported to the panel via node metrics).
func (t *SpeedTracker) BpsLimitedUserCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.bpsUsers)
}

// LimitedUserCount returns the number of users with active speed limits.
func (t *SpeedTracker) LimitedUserCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.buckets)
}
