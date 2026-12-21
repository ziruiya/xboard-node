package log3

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// F-N-17-20: a partial consume whose final read returns (n > 0,
// io.EOF) must still truncate the file. Before the fix the EOF
// branch closed the file first and Truncate then failed with
// "file already closed", so every partial consume errored out.
func TestConsumeFoldedLogPartialTailAfterEOF(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	g := groupKey{Node: 1, User: 1, Hour: HourStart(time.Now()).Format(time.RFC3339), AgentGeneration: 1}
	content := make([]byte, 40000)
	for i := range content {
		content[i] = byte(i % 251)
	}
	path := filepath.Join(dir, foldedLogName(g))
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.currentBytes = int64(len(content))
	r.mu.Unlock()
	// Remaining tail (20000 bytes) is smaller than the 32KiB move
	// buffer, so the first ReadAt reports io.EOF with n > 0.
	const consumed = int64(20000)
	if err := r.consumeFoldedLog(g, consumed); err != nil {
		t.Fatalf("partial consume failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content[consumed:]) {
		t.Fatalf("remaining content mismatch: got %d bytes, want the %d-byte tail", len(got), len(content)-int(consumed))
	}
	if disk := r.DiskBytes(); disk != int64(len(content))-consumed {
		t.Fatalf("ring byte accounting=%d, want %d", disk, int64(len(content))-consumed)
	}
}

// F-N-17-44: once Flush has published sealedThrough past an hour,
// Record must refuse observations for that hour instead of silently
// reopening it, and the refusal must be visible in Stats.
func TestRecordRejectsObservationForSealedHour(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	hour := HourStart(time.Now()).Add(-2 * time.Hour)
	a.Record(Observation{Window: hour.Add(60 * time.Second), UserID: 7, FactSource: "requested_ip", DestIP: "203.0.113.7", Sessions: 1})
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	a.Record(Observation{Window: hour.Add(120 * time.Second), UserID: 7, FactSource: "requested_ip", DestIP: "203.0.113.8", Sessions: 5})
	if got := a.Stats().LateSealedDropped; got != 1 {
		t.Fatalf("late sealed drops=%d, want 1", got)
	}
	if len(a.rows) != 0 {
		t.Fatalf("late observation entered pending rows: %d", len(a.rows))
	}
	// The current (unsealed) hour is still accepted.
	now := HourStart(time.Now())
	a.Record(Observation{Window: now.Add(30 * time.Second), UserID: 7, FactSource: "requested_ip", DestIP: "203.0.113.9", Sessions: 1})
	if len(a.rows) != 1 {
		t.Fatalf("current-hour observation was refused: rows=%d", len(a.rows))
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice(nil, hour, hour.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DestIP != "203.0.113.7" {
		t.Fatalf("sealed hour rows=%+v, want only the pre-seal row", rows)
	}
}

// F-N-17-2 / F-N-17-57: when folded-log consumption fails after
// some items were appended, Flush must requeue every item it has
// not appended yet. Before the fix it returned immediately and the
// remaining swapped-out evidence rows were lost for good.
func TestFlushConsumeFailureRequeuesUnappendedRows(t *testing.T) {
	for attempt := 0; attempt < 8; attempt++ {
		dir := t.TempDir()
		r, err := NewRing(dir, 1, "token")
		if err != nil {
			t.Fatal(err)
		}
		a := NewAggregator(r, 1, 1)
		h := HourStart(time.Now())
		g1 := groupKey{Node: 1, User: 1, Hour: h.Format(time.RFC3339), AgentGeneration: 1}
		a.Record(Observation{Window: h, UserID: 1, FactSource: "requested_ip", DestIP: "10.0.0.1", Sessions: 1})
		if _, err := r.appendFoldedHash(g1, canonicalHash16("fix-n3-consume")); err != nil {
			t.Fatal(err)
		}
		a.mu.Lock()
		a.foldedLogGroups[g1] = false
		a.mu.Unlock()
		for u := 2; u <= 6; u++ {
			a.Record(Observation{Window: h, UserID: u, FactSource: "requested_ip", DestIP: fmt.Sprintf("10.0.1.%d", u), Sessions: 1})
		}
		logName := foldedLogName(g1)
		r.removeFile = func(path string) error {
			if filepath.Base(path) == logName {
				return errors.New("injected folded-log remove failure")
			}
			return os.Remove(path)
		}
		if err := a.Flush(); err == nil {
			t.Fatal("flush must surface the injected consume failure")
		}
		r.removeFile = nil
		if err := a.Flush(); err != nil {
			t.Fatalf("attempt %d: retry flush failed: %v", attempt, err)
		}
		rows, err := r.ReadSlice(nil, h, h.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		for _, row := range rows {
			if !row.Overflow {
				counts[row.DestIP]++
			}
		}
		for u := 2; u <= 6; u++ {
			ip := fmt.Sprintf("10.0.1.%d", u)
			if counts[ip] != 1 {
				t.Fatalf("attempt %d: row %s count=%d, want exactly 1 (all rows: %+v)", attempt, ip, counts[ip], rows)
			}
		}
		if counts["10.0.0.1"] != 1 {
			t.Fatalf("attempt %d: folded-log group kept row count=%d, want exactly 1", attempt, counts["10.0.0.1"])
		}
	}
}

// F-N-17-53: Flush must not read a.truncatedGroups after releasing
// a.mu. This test drives Flush concurrently with locked writes to
// truncatedGroups (the same writes Record performs via
// recordFoldedAppendLocked) and is meant to run under -race.
func TestFlushConcurrentWithTruncatedGroupWrites(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		g := groupKey{Node: 1, User: 99, Hour: h.Format(time.RFC3339), AgentGeneration: 1}
		for {
			select {
			case <-stop:
				return
			default:
			}
			a.mu.Lock()
			a.truncatedGroups[g] = a.truncatedEpoch
			delete(a.truncatedGroups, g)
			a.mu.Unlock()
		}
	}()
	for i := 0; i < 50; i++ {
		a.Record(Observation{Window: h, UserID: i + 1, FactSource: "requested_ip", DestIP: fmt.Sprintf("10.9.0.%d", i+1), Sessions: 1})
		if err := a.Flush(); err != nil {
			close(stop)
			wg.Wait()
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

// F-N-16-3: the empty-hour sweep in candidateHours must terminate
// at the retention/prune horizon instead of scanning from a
// StartedAt that never advances; hours older than the prune cutoff
// can never be marked exported and were re-pushed every cycle.
func TestCandidateHoursSweepIsBoundedByRetention(t *testing.T) {
	r, a, hour := seedSealedHour(t)
	e := NewBrowseExporter("http://127.0.0.1:1", "token", 3, 1, r, a, true)
	e.state.StartedAt = time.Now().Add(-24 * 365 * time.Hour).Unix()
	hours, _, err := e.candidateHours()
	if err != nil {
		t.Fatal(err)
	}
	if max := int(Retention/time.Hour) + 2; len(hours) > max {
		t.Fatalf("candidate hours=%d, want at most %d (sweep not bounded by retention)", len(hours), max)
	}
	cutoff := time.Now().Add(-Retention - time.Hour).Unix()
	found := false
	for _, hr := range hours {
		if hr < cutoff-3600 {
			t.Fatalf("candidate hour %d is older than the prune cutoff %d and would be re-pushed forever", hr, cutoff)
		}
		if hr == hour.Unix() {
			found = true
		}
	}
	if !found {
		t.Fatalf("seeded sealed hour %d missing from candidates %v", hour.Unix(), hours)
	}
}
