package health

import "testing"

// FP-N-14 (R-3): the health ingest endpoint was renamed to the neutral
// generic path; the node must emit only the new path.
func TestRenameHealthIngestPath(t *testing.T) {
	if ingestPath != "/api/v2/diagnostics/health/ingest" {
		t.Fatalf("ingestPath = %q, want /api/v2/diagnostics/health/ingest", ingestPath)
	}
	c, err := NewChannel("https://panel.example", "tok", 1)
	if err != nil {
		t.Fatalf("NewChannel: %v", err)
	}
	if c.endpoint != "https://panel.example/api/v2/diagnostics/health/ingest" {
		t.Fatalf("endpoint = %q, want new health ingest path", c.endpoint)
	}
}
