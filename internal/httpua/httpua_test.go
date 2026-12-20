package httpua

import (
	"net/http"
	"strings"
	"testing"
)

func TestApplySetsNeutralUserAgent(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	Apply(req)
	got := req.Header.Get("User-Agent")
	if got != UserAgent {
		t.Fatalf("User-Agent = %q, want %q", got, UserAgent)
	}
	if got == "" || strings.Contains(got, "Go-http-client") {
		t.Fatalf("User-Agent must be set and non-default, got %q", got)
	}
	if h := Header().Get("User-Agent"); h != UserAgent {
		t.Fatalf("Header() User-Agent = %q, want %q", h, UserAgent)
	}
	Apply(nil) // must not panic
}
