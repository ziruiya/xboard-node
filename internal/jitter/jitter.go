// Package jitter centralises randomised timing for periodic reports
// (FP-N-17) and exponential backoff (FP-N-18).
//
// Periodic intervals are resampled on every cycle within ±20% of the
// nominal interval (inside the required ±10–25% band); nominal values
// themselves never change. Backoff uses "full jitter": the actual wait
// is uniform in (0, cap], and once the nominal cap is reached the cap
// itself is randomised to 75–125% of nominal (60s -> 45–75s).
package jitter

import (
	"math/rand"
	"time"
)

// Periodic returns d jittered by ±20%: uniform in [0.8d, 1.2d].
// Non-positive d is returned unchanged; the result is never zero
// for positive d and cannot overflow for sane durations.
func Periodic(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	delta := d / 5
	if delta <= 0 {
		return d
	}
	out := d + time.Duration(rand.Int63n(int64(2*delta+1))) - delta
	if out <= 0 {
		return d
	}
	return out
}

// RandomizedCap returns max randomised to [0.75*max, 1.25*max]
// (e.g. 60s -> uniform in [45s, 75s]).
func RandomizedCap(max time.Duration) time.Duration {
	if max <= 0 {
		return max
	}
	lo := max * 3 / 4
	span := max/2 + 1
	return lo + time.Duration(rand.Int63n(int64(span)))
}

// BackoffDelay returns a full-jitter wait uniform in (0, cap] where
// cap is backoff, or RandomizedCap(max) once backoff >= max (>0).
func BackoffDelay(backoff, max time.Duration) time.Duration {
	if backoff <= 0 {
		return 0
	}
	capD := backoff
	if max > 0 && capD >= max {
		capD = RandomizedCap(max)
	}
	if capD <= 1 {
		return capD
	}
	return time.Duration(1 + rand.Int63n(int64(capD)))
}

// NextBackoff returns the next nominal exponential backoff:
// initial when cur <= 0, otherwise cur doubled, capped at max (>0),
// with overflow saturation at max.
func NextBackoff(cur, initial, max time.Duration) time.Duration {
	if cur <= 0 {
		return initial
	}
	if max > 0 && cur >= max {
		return max
	}
	next := cur * 2
	if next < cur { // overflow
		return max
	}
	if max > 0 && next > max {
		return max
	}
	return next
}

// FullCount returns a full-jitter count uniform in [1, nominal]
// (nominal <= 1 returns nominal). Used for count-based backoffs
// whose unit is loop ticks rather than a duration.
func FullCount(nominal int) int {
	if nominal <= 1 {
		return nominal
	}
	return 1 + rand.Intn(nominal)
}

// Ticker is a drop-in replacement for time.Ticker that resamples a
// jittered interval (via Periodic) after every delivery.
type Ticker struct {
	C       <-chan time.Time
	ch      chan time.Time
	stop    chan struct{}
	stopped chan struct{}
	once    bool
}

func NewTicker(d time.Duration) *Ticker {
	ch := make(chan time.Time, 1)
	t := &Ticker{C: ch, ch: ch, stop: make(chan struct{}), stopped: make(chan struct{})}
	go t.run(d)
	return t
}

func (t *Ticker) run(d time.Duration) {
	defer close(t.stopped)
	for {
		timer := time.NewTimer(Periodic(d))
		select {
		case <-t.stop:
			timer.Stop()
			return
		case now := <-timer.C:
			select {
			case t.ch <- now:
			default:
			}
		}
	}
}

func (t *Ticker) Stop() {
	if t.once {
		return
	}
	t.once = true
	close(t.stop)
	<-t.stopped
}
