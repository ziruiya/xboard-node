package diagnostics

import "testing"

// F-N-06-23: seal must not overwrite WindowAbandoned. A window that
// was disabled mid-flight (disable->enable in the same window) is
// abandoned and must never emit a forensic report pretending to be
// a complete observation; before the fix seal unconditionally set
// WindowSealed, defeating the guard in sealForensic.
//
// The collector is built exactly like testCollector (a bare channel
// with in-memory queues) so the test touches no global forensic
// budget state.
func TestSealKeepsAbandonedWindowAbandoned(t *testing.T) {
	ch := &Channel{queue: newReportQueue(), forensicQueue: newReportQueue()}
	c := NewCollector(ch, testTable(t), 1)
	generation := uint64(7)
	c.SetGeneration(&generation)
	c.mu.Lock()
	c.start, c.since, c.last = testBase, testBase, testBase
	c.mu.Unlock()
	t.Cleanup(func() {
		c.mu.Lock()
		c.releaseForensicUsers()
		c.releaseForensicSessions()
		clear(c.active)
		c.mu.Unlock()
		ch.queue.drain()
		ch.forensicQueue.drain()
	})

	c.SetForensicEnabled(false)
	c.SetForensicEnabled(true)
	if c.windowState != WindowAbandoned {
		t.Fatalf("pre-seal window=%s, want ABANDONED", c.windowState)
	}
	c.mu.Lock()
	c.seal(c.start.Add(windowSize))
	c.mu.Unlock()
	if c.windowState != WindowAbandoned {
		t.Fatalf("seal overwrote abandoned window state: %s", c.windowState)
	}
	if got := ch.forensicQueue.len(); got != 0 {
		t.Fatalf("abandoned window emitted a forensic report: queued=%d", got)
	}
}
