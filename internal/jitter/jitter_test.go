package jitter

import (
	"testing"
	"time"
)

func TestPeriodicBoundsAndSpread(t *testing.T) {
	for _, d := range []time.Duration{200 * time.Millisecond, 10 * time.Second, 30 * time.Second, 60 * time.Second, 300 * time.Second} {
		lo, hi := d*4/5, d*6/5
		var mn, mx time.Duration = d * 10, 0
		seen := map[time.Duration]bool{}
		for i := 0; i < 5000; i++ {
			v := Periodic(d)
			if v < lo || v > hi {
				t.Fatalf("Periodic(%v)=%v outside [%v,%v]", d, v, lo, hi)
			}
			if v <= 0 {
				t.Fatalf("Periodic(%v)=%v not positive", d, v)
			}
			if v < mn {
				mn = v
			}
			if v > mx {
				mx = v
			}
			seen[v] = true
		}
		if len(seen) < 100 {
			t.Fatalf("Periodic(%v) only %d distinct values", d, len(seen))
		}
		if mn > d*9/10 || mx < d*11/10 {
			t.Fatalf("Periodic(%v) spread [%v,%v] does not approach both bounds", d, mn, mx)
		}
	}
	if Periodic(0) != 0 || Periodic(-time.Second) != -time.Second {
		t.Fatal("non-positive durations must pass through")
	}
	// Near-max duration must not overflow to <=0.
	if v := Periodic(time.Duration(1) << 62); v <= 0 {
		t.Fatalf("Periodic overflow: %v", v)
	}
}

func TestBackoffDelayFullJitter(t *testing.T) {
	for i := 0; i < 5000; i++ {
		v := BackoffDelay(time.Second, 60*time.Second)
		if v <= 0 || v > time.Second {
			t.Fatalf("BackoffDelay(1s)=%v outside (0,1s]", v)
		}
		v = BackoffDelay(60*time.Second, 60*time.Second)
		if v <= 0 || v > 75*time.Second {
			t.Fatalf("BackoffDelay(60s cap)=%v outside (0,75s]", v)
		}
	}
	if BackoffDelay(0, time.Minute) != 0 {
		t.Fatal("zero backoff must stay zero")
	}
}

func TestRandomizedCapRange(t *testing.T) {
	var mn, mx time.Duration = time.Hour, 0
	for i := 0; i < 5000; i++ {
		v := RandomizedCap(60 * time.Second)
		if v < 45*time.Second || v > 75*time.Second {
			t.Fatalf("RandomizedCap(60s)=%v outside [45s,75s]", v)
		}
		if v < mn {
			mn = v
		}
		if v > mx {
			mx = v
		}
	}
	if mn > 50*time.Second || mx < 70*time.Second {
		t.Fatalf("RandomizedCap spread [%v,%v] too narrow", mn, mx)
	}
}

func TestNextBackoff(t *testing.T) {
	cases := []struct{ cur, want time.Duration }{
		{0, time.Second}, {time.Second, 2 * time.Second}, {32 * time.Second, 60 * time.Second},
		{60 * time.Second, 60 * time.Second}, {time.Duration(1) << 62, 60 * time.Second},
	}
	for _, c := range cases {
		if got := NextBackoff(c.cur, time.Second, 60*time.Second); got != c.want {
			t.Fatalf("NextBackoff(%v)=%v want %v", c.cur, got, c.want)
		}
	}
}

func TestFullCount(t *testing.T) {
	for i := 0; i < 2000; i++ {
		if v := FullCount(8); v < 1 || v > 8 {
			t.Fatalf("FullCount(8)=%d outside [1,8]", v)
		}
	}
	if FullCount(1) != 1 || FullCount(0) != 0 {
		t.Fatal("FullCount edge values")
	}
}

func TestTickerDeliversAndStops(t *testing.T) {
	tk := NewTicker(20 * time.Millisecond)
	select {
	case <-tk.C:
	case <-time.After(2 * time.Second):
		t.Fatal("jitter ticker did not deliver")
	}
	tk.Stop()
	tk.Stop() // idempotent
}
