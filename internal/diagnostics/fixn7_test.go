package diagnostics

import (
	"testing"
	"time"
)

// F-N-05-21 regression: forensic enqueue must register the node in the
// queue nodes table so softLimit grows with the observed node count.
func TestEnqueueForensicTracksNode(t *testing.T) {
	q := newReportQueue()
	ok := q.enqueueForensic(ForensicReport{NodeID: 42, Start: time.Now()}, time.Now(), func() {})
	if !ok {
		t.Fatal("enqueueForensic should accept a small report")
	}
	if q.nodes == nil || q.nodes.Len() != 1 {
		t.Fatalf("nodes tracked = %v, want 1", q.nodes)
	}
	// Release every global forensic budget charge this queue took
	// (items AND the schedule-table/aux charges that newReportQueue
	// commits at construction): agentForensicBudget is
	// process-global, and a leaked table charge silently disables
	// forensic coverage for every later test in this package.
	q.drain()
}
