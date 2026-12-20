package diagnostics

import "testing"

// FP-N-14 (R-3): the diagnostics ingest endpoint was renamed to the
// neutral generic path; the node must emit only the new path.
func TestRenameDiagnosticsIngestPath(t *testing.T) {
	if ingestPath != "/api/v2/diagnostics/logs/ingest" {
		t.Fatalf("ingestPath = %q, want /api/v2/diagnostics/logs/ingest", ingestPath)
	}
}
