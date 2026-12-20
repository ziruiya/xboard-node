package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// releaseServer serves one artifact plus a SHA256SUMS manifest whose content
// is supplied by the test, mimicking a GitHub release download layout.
func releaseServer(t *testing.T, artifact string, payload []byte, manifest string, manifestStatus int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest/download/"+artifact, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	mux.HandleFunc("/releases/latest/download/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		if manifestStatus != http.StatusOK {
			w.WriteHeader(manifestStatus)
			return
		}
		_, _ = w.Write([]byte(manifest))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	old := downloadBase
	downloadBase = srv.URL + "/releases"
	t.Cleanup(func() { downloadBase = old })
	return srv
}

func sha256Hex(b []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func TestDownloadVerifiedFileGoodChecksum(t *testing.T) {
	artifact := "xboard-node-linux-amd64"
	payload := []byte("fake-binary-v1")
	manifest := sha256Hex(payload) + "  " + artifact + "\n"
	srv := releaseServer(t, artifact, payload, manifest, http.StatusOK)

	dest := filepath.Join(t.TempDir(), "bin")
	if err := downloadVerifiedFile(srv.URL+"/releases/latest/download/"+artifact, artifact, "latest", dest); err != nil {
		t.Fatalf("valid checksum rejected: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("dest content mismatch: %q, err=%v", got, err)
	}
}

func TestDownloadVerifiedFileBadChecksumRejected(t *testing.T) {
	artifact := "xbctl-linux-amd64"
	payload := []byte("evil-binary")
	manifest := sha256Hex([]byte("something-else")) + "  " + artifact + "\n"
	srv := releaseServer(t, artifact, payload, manifest, http.StatusOK)

	dest := filepath.Join(t.TempDir(), "bin")
	err := downloadVerifiedFile(srv.URL+"/releases/latest/download/"+artifact, artifact, "latest", dest)
	if err == nil {
		t.Fatal("mismatched checksum was accepted")
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("unverified file left behind: %v", statErr)
	}
}

func TestDownloadVerifiedFileMissingManifestRejected(t *testing.T) {
	artifact := "xboard-node-linux-arm64"
	payload := []byte("fake-binary")
	srv := releaseServer(t, artifact, payload, "", http.StatusNotFound)

	dest := filepath.Join(t.TempDir(), "bin")
	err := downloadVerifiedFile(srv.URL+"/releases/latest/download/"+artifact, artifact, "latest", dest)
	if err == nil {
		t.Fatal("download without a checksums manifest was accepted")
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("unverified file left behind: %v", statErr)
	}
}

func TestDownloadVerifiedFileMissingEntryRejected(t *testing.T) {
	artifact := "xbctl-linux-arm64"
	payload := []byte("fake-binary")
	manifest := sha256Hex(payload) + "  some-other-artifact\n"
	srv := releaseServer(t, artifact, payload, manifest, http.StatusOK)

	dest := filepath.Join(t.TempDir(), "bin")
	if err := downloadVerifiedFile(srv.URL+"/releases/latest/download/"+artifact, artifact, "latest", dest); err == nil {
		t.Fatal("download with no manifest entry for the artifact was accepted")
	}
}

func TestParseSHA256SUMS(t *testing.T) {
	payload := []byte("abc")
	good := sha256Hex(payload)
	manifest := "# comment\n" + good + " *xboard-node-linux-amd64\n" + sha256Hex([]byte("x")) + "  xbctl-linux-amd64\n"
	got, err := parseSHA256SUMS(manifest, "xboard-node-linux-amd64")
	if err != nil || got != good {
		t.Fatalf("parse = %q, %v; want %q", got, err, good)
	}
	if _, err := parseSHA256SUMS("zzzz  xboard-node-linux-amd64\n", "xboard-node-linux-amd64"); err == nil {
		t.Fatal("malformed digest accepted")
	}
	if _, err := parseSHA256SUMS(manifest, "missing-artifact"); err == nil {
		t.Fatal("missing entry accepted")
	}
}

func TestChecksumsURLLayout(t *testing.T) {
	old := downloadBase
	downloadBase = "https://github.com/ziruiya/xboard-node/releases"
	t.Cleanup(func() { downloadBase = old })
	if got := checksumsURL("latest"); got != "https://github.com/ziruiya/xboard-node/releases/latest/download/SHA256SUMS" {
		t.Fatalf("latest checksums URL = %s", got)
	}
	if got := checksumsURL("v1.2.3"); got != "https://github.com/ziruiya/xboard-node/releases/download/v1.2.3/SHA256SUMS" {
		t.Fatalf("versioned checksums URL = %s", got)
	}
	if !strings.HasPrefix(resolveDownloadURL("xbctl-linux-amd64", "latest"), "https://github.com/ziruiya/xboard-node/releases/") {
		t.Fatalf("download base is not the first-party repo: %s", resolveDownloadURL("xbctl-linux-amd64", "latest"))
	}
}
