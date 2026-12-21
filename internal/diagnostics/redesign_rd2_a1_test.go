package diagnostics

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	rd2Source = netip.MustParseAddr("192.0.2.10")
	rd2Target = netip.MustParseAddr("203.0.113.7")
)

func rd2Await(t *testing.T, done <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func rd2Write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func rd2ReadState(t *testing.T, path string) forensicStateFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	state, ok := parseForensicStateFile(raw)
	if !ok {
		t.Fatalf("invalid state file %s: %s", path, raw)
	}
	return state
}

func rd2NewChannel(t *testing.T, dir string, machine int) *Channel {
	t.Helper()
	ch, err := NewChannel("https://panel.example.invalid", "token", dir, machine)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func rd2ActiveChannel(t *testing.T, dir string, machine int) *Channel {
	t.Helper()
	rd2Write(t, filepath.Join(dir, FirstInitMarkerName), "authorization")
	ch := rd2NewChannel(t, dir, machine)
	if ch.currentSubsystemState() != SubsystemActive {
		t.Fatalf("authorized channel state=%s", ch.currentSubsystemState())
	}
	return ch
}

func rd2StopChannel(t *testing.T, ch *Channel) {
	t.Helper()
	cancel, done := rdRunChannel(t, ch)
	cancel()
	rd2Await(t, done, 2500*time.Millisecond, "channel shutdown")
}

func rd2CleanupChannel(t *testing.T, ch *Channel) {
	t.Helper()
	t.Cleanup(func() { rd2StopChannel(t, ch) })
}

func rd2Collector(t *testing.T, ch *Channel, node int) *Collector {
	t.Helper()
	c := NewCollector(ch, testTable(t), node)
	generation := uint64(7)
	c.SetGeneration(&generation)
	return c
}

func rd2RunCollector(t *testing.T, c *Collector) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		rd2Await(t, done, time.Second, "collector shutdown")
	})
	return cancel, done
}

func rd2Advance(c *Collector, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.enabled {
		c.advance(now)
	}
}

type rd2RoundTripper func(*http.Request) (*http.Response, error)

func (f rd2RoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func rd2UseReceiver(ch *Channel, server *httptest.Server) {
	ch.client = server.Client()
	ch.endpoint = server.URL
}

// LIFE-L2: session activity and real rollover race collector and channel shutdown.
func TestRD2_LIFE_L2_ConcurrentShutdown(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 221)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`)
	}))
	defer server.Close()
	rd2UseReceiver(ch, server)
	c := rd2Collector(t, ch, 42)
	sealing, resume := make(chan struct{}), make(chan struct{})
	resumeRollover := sync.OnceFunc(func() { close(resume) })
	defer resumeRollover()
	c.mu.Lock()
	base := c.start.Add(windowSize)
	c.mu.Unlock()
	stopCollector, collectorDone := rd2RunCollector(t, c)
	stopChannel, channelDone := rdRunChannel(t, ch)
	t.Cleanup(stopChannel)

	var producers sync.WaitGroup
	hot, overlap := make(chan struct{}, 8), make(chan struct{})
	for g := 0; g < cap(hot); g++ {
		producers.Add(1)
		go func() {
			defer producers.Done()
			attempt := func(now time.Time) {
				if s := c.open(now, 1000+g, rd2Source, rd2Target, false, 443); s != nil {
					s.close(now, false)
				}
			}
			attempt(base.Add(-time.Nanosecond))
			hot <- struct{}{}
			<-overlap
			for i := 0; i < 30; i++ {
				now := base.Add(time.Duration(i/10) * windowSize)
				attempt(now)
				rd2Advance(c, now)
			}
		}()
	}
	for i := 0; i < cap(hot); i++ {
		<-hot
	}
	c.mu.Lock()
	c.afterWindowSeal = sync.OnceFunc(func() {
		close(sealing)
		<-resume
	})
	c.mu.Unlock()
	rolloverDone := make(chan struct{})
	go func() {
		defer close(rolloverDone)
		rd2Advance(c, base)
	}()
	rd2Await(t, sealing, time.Second, "rollover seal")
	close(overlap)
	stopChannel()
	stopCollector()
	resumeRollover()
	rd2Await(t, rolloverDone, time.Second, "in-progress rollover")
	producers.Wait()
	rd2Await(t, collectorDone, time.Second, "collector exit")
	rd2Await(t, channelDone, 2500*time.Millisecond, "channel exit")
	// M1 is still allowed to enqueue after the channel's drain. The test
	// has now joined those producers and can release their queue backing.
	ch.queue.drain()

	end := ch.currentSubsystemState()
	if end != SubsystemStopped && end != SubsystemStoppedUnclean {
		t.Fatalf("shutdown ended in %s", end)
	}
	var states []string
	for len(ch.stateLog) > 0 {
		states = append(states, <-ch.stateLog)
	}
	want := []string{"state=ACTIVE", "state=DRAINING", "state=PERSISTING", "state=" + string(end)}
	if len(states) != len(want) {
		t.Fatalf("lifecycle log=%v, want %v", states, want)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("lifecycle log=%v, want %v", states, want)
		}
	}
}

// LIFE-L4: shutdown abandons an observed, unsealed window without wire or loss artifacts.
func TestRD2_LIFE_L4_UnsealedWindowAbandoned(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 222)
	var received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var envelope struct{ Type string }
		if json.NewDecoder(r.Body).Decode(&envelope) == nil && envelope.Type == "diag.forensic.v1" {
			received.Add(1)
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`)
	}))
	defer server.Close()
	rd2UseReceiver(ch, server)
	c := rd2Collector(t, ch, 42)
	stopCollector, collectorDone := rd2RunCollector(t, c)
	stopChannel, channelDone := rdRunChannel(t, ch)
	t.Cleanup(stopChannel)
	c.mu.Lock()
	now := c.last
	c.mu.Unlock()
	if s := c.open(now, 1001, rd2Source, rd2Target, false, 443); s == nil {
		t.Fatal("open failed")
	}
	c.mu.Lock()
	observed, state, users := c.observed, c.windowState, c.forensicUsers.Len()
	c.mu.Unlock()
	if observed != 1 || state != WindowOpen || users != 1 {
		t.Fatalf("pre-stop window state=%s observed=%d users=%d", state, observed, users)
	}
	before := ch.forensicDrops.Load()
	durableBefore, historyBefore := ch.forensicWatermarkSnapshot()
	stopCollector()
	rd2Await(t, collectorDone, time.Second, "unsealed collector shutdown")
	stopChannel()
	rd2Await(t, channelDone, 2500*time.Millisecond, "channel shutdown")
	durableAfter, historyAfter := ch.forensicWatermarkSnapshot()
	c.mu.Lock()
	finalWindowState := c.windowState
	c.mu.Unlock()
	if finalWindowState != WindowAbandoned || received.Load() != 0 || ch.forensicQueue.len() != 0 ||
		ch.forensicDrops.Load() != before || durableAfter != durableBefore || historyAfter != historyBefore {
		t.Fatalf("state=%s received=%d queued=%d drops=%d->%d watermark=(%d,%v)->(%d,%v)",
			finalWindowState, received.Load(), ch.forensicQueue.len(), before, ch.forensicDrops.Load(),
			durableBefore, historyBefore, durableAfter, historyAfter)
	}
	if state := rd2ReadState(t, ch.forensicState); state.Value != before || !state.CleanShutdown {
		t.Fatalf("unsealed shutdown persisted %+v, want clean with no shard losses", state)
	}
}

// LIFE-L6: inspect the old window at the seal boundary and follow a live
// session and its ledger coverage into the new window.
func TestRD2_LIFE_L6_RolloverOrder(t *testing.T) {
	ch := rd2ActiveChannel(t, t.TempDir(), 223)
	rd2CleanupChannel(t, ch)
	c := rd2Collector(t, ch, 42)
	rd2RunCollector(t, c)
	c.mu.Lock()
	now, oldStart, salt := c.last, c.start, c.forensicSalt
	c.mu.Unlock()
	live := c.open(now, 1001, rd2Source, rd2Target, false, 443)
	if live == nil {
		t.Fatal("open failed")
	}
	// Exhaust the two real allocation classes needed to track another
	// session, then restore capacity before rollover.
	_, used := agentForensicBudget.snapshot()
	sessionReserve := forensicBudgetCaps[forensicSessionClass] - used[forensicSessionClass]
	countsReserve := forensicBudgetCaps[forensicCountsClass] - used[forensicCountsClass]
	sessionHandle, ok := agentForensicBudget.reserveHandle(forensicSessionClass, sessionReserve)
	if !ok {
		t.Fatal("could not inject session allocation pressure")
	}
	releaseSession := sync.OnceFunc(func() { agentForensicBudget.abortHandle(sessionHandle) })
	defer releaseSession()
	countsHandle, ok := agentForensicBudget.reserveHandle(forensicCountsClass, countsReserve)
	if !ok {
		t.Fatal("could not inject counts allocation pressure")
	}
	releaseCounts := sync.OnceFunc(func() { agentForensicBudget.abortHandle(countsHandle) })
	defer releaseCounts()
	untracked := c.open(now, 1002, rd2Source, rd2Target, false, 443)
	if untracked == nil {
		t.Fatal("M1 open failed during forensic pressure")
	}
	untracked.close(now, false)
	releaseCounts()
	releaseSession()
	c.mu.Lock()
	oldSession, oldOK := c.forensicSessions.Get(live)
	oldObserved, wasDegraded := c.observed, c.forensicUntrackedDegraded
	c.mu.Unlock()
	if !oldOK || oldObserved != 2 || !wasDegraded {
		t.Fatalf("old session covered=%v, observed=%d, degraded=%v", oldOK, oldObserved, wasDegraded)
	}
	_, before := agentForensicBudget.snapshot()
	var sealed WindowState
	var observedAtSeal uint64
	var coveredAtSeal, degradedAtSeal bool
	c.mu.Lock()
	c.afterWindowSeal = func() {
		sealed, observedAtSeal = c.windowState, c.observed
		degradedAtSeal = c.forensicUntrackedDegraded
		_, coveredAtSeal = c.forensicSessions.Get(live)
	}
	c.mu.Unlock()
	rd2Advance(c, oldStart.Add(windowSize))
	c.mu.Lock()
	newSession, newOK := c.forensicSessions.Get(live)
	newState, newStart, newSalt := c.windowState, c.start, c.forensicSalt
	carried, stillDegraded := c.forensicUsers.Len(), c.forensicUntrackedDegraded
	c.afterWindowSeal = nil
	c.mu.Unlock()
	_, after := agentForensicBudget.snapshot()
	if sealed != WindowDelivering || observedAtSeal != oldObserved || !coveredAtSeal || !degradedAtSeal {
		t.Fatalf("seal state=%s observed=%d covered=%v degraded=%v", sealed, observedAtSeal, coveredAtSeal, degradedAtSeal)
	}
	if !newOK || newSession != oldSession || carried != 1 ||
		after[forensicSessionClass] != before[forensicSessionClass] {
		t.Fatalf("rollover session covered=%v, carried=%d, session charge=%d->%d", newOK, carried,
			before[forensicSessionClass], after[forensicSessionClass])
	}
	if newState != WindowOpen || !newStart.Equal(oldStart.Add(windowSize)) || newSalt == salt || stillDegraded {
		t.Fatalf("rollover state=%s start=%s salt changed=%v degraded=%v", newState, newStart, newSalt != salt, stillDegraded)
	}
	if s := c.open(newStart, 1002, rd2Source, rd2Target, false, 443); s == nil {
		t.Fatal("new window refused session")
	}
	c.mu.Lock()
	newObserved := c.observed
	c.mu.Unlock()
	ch.forensicQueue.mu.Lock()
	var receipts []ForensicReport
	for _, item := range ch.forensicQueue.items {
		if item.forensic != nil {
			receipts = append(receipts, *item.forensic)
		}
	}
	ch.forensicQueue.mu.Unlock()
	if len(receipts) != 1 || receipts[0].ObservedConnections != oldObserved ||
		!receipts[0].Start.Equal(oldStart) || !receipts[0].SketchOverflowSaturated || newObserved != 1 {
		t.Fatalf("immutable old-window receipts=%+v, new observed=%d, drops=%d", receipts, newObserved, ch.forensicDrops.Load())
	}
}
