package log3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAggregatorRetainsIndependentFactsForSameDomain(t *testing.T) {
	// Setup errors are checked, not discarded (NU-6 M-3571): a
	// failed NewRing used to leave a nil ring whose panic hid the
	// real setup problem.
	r, err := NewRing(t.TempDir(), 12, "secret")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 7)
	h := HourStart(time.Now())
	a.Record(Observation{Window: h, UserID: 1, DestDomain: "example.com", DestPort: 443, FactSource: "requested_domain", Sessions: 1})
	a.Record(Observation{Window: h, UserID: 1, DestIP: "8.8.8.8", DestPort: 443, FactSource: "requested_ip", Sessions: 1})
	a.Record(Observation{Window: h, UserID: 1, DestDomain: "example.com", DestIP: "", DestPort: 443, FactSource: "dns_query", Sessions: 1})
	a.Record(Observation{Window: h, UserID: 1, DestDomain: "sni.example", DestPort: 443, FactSource: "sni_observed", Sessions: 1})
	a.Record(Observation{Window: h, UserID: 1, DestDomain: "example.com", DestPort: 443, FactSource: "requested_domain", ResolvedIPs: []string{"1.2.3.4"}, Sessions: 1})
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice(nil, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, row := range rows {
		got[row.FactSource] = true
	}
	for _, fact := range []string{"requested_domain", "requested_ip", "resolved_ip", "sni_observed", "dns_query"} {
		if !got[fact] {
			t.Errorf("missing fact %s", fact)
		}
	}
	if len(rows) < 5 {
		t.Errorf("independent same-domain facts were not retained: %d rows", len(rows))
	}
}

func TestTopKOverflowAccounting(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	for i := 0; i < TopK+20; i++ {
		quality := 1
		if i < 20 {
			quality = 0
		}
		// Realistic distinct domains (NU-6 M-3542): the fixture
		// used string(rune(i)), i.e. control characters and
		// NUL bytes as "domains", which no real observation
		// can contain.
		a.Record(Observation{Window: h, UserID: 9, DestDomain: fmt.Sprintf("host-%d.example", i), DestPort: 443, FactSource: "requested_domain", Sessions: 1, Established: 2, DialFail: 3, BytesUp: int64(i + 1), BytesDown: int64(i + 2), EvidenceQuality: quality})
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, _ := r.ReadSlice([]int{9}, h, h.Add(time.Hour))
	var overflow Omit
	_ = overflow
	var overflowCount int64
	for _, row := range rows {
		if row.Overflow {
			overflowCount = row.OmittedCount
		}
	}
	if overflowCount != 20 {
		t.Errorf("omitted_count=%d want 20", overflowCount)
	}
	for _, row := range rows {
		if row.Overflow {
			if row.EvidenceQuality != 0 {
				t.Errorf("overflow quality=%d want folded minimum 0", row.EvidenceQuality)
			}
			if row.Sessions != 20 || row.Established != 40 || row.DialFail != 60 || row.BytesUp != 210 || row.BytesDown != 230 {
				t.Errorf("overflow stats not summed: %+v", row)
			}
		}
	}
}

func TestTopKOverflowKeepsAttributionGroupsSeparate(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	for _, attribution := range []struct {
		entry      int
		version    int
		generation int
	}{
		{entry: 10, version: 1, generation: 4},
		{entry: 20, version: 2, generation: 5},
	} {
		for i := 0; i < TopK+1; i++ {
			a.Record(Observation{
				Window: h, UserID: 9, EntryMappingID: attribution.entry,
				EntryMappingVer: attribution.version, AgentGeneration: attribution.generation,
				DestDomain: fmt.Sprintf("%d-%d.example", attribution.entry, i),
				FactSource: "requested_domain", BytesUp: int64(i),
			})
		}
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice([]int{9}, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	overflowGroups := make(map[[3]int]int)
	for _, row := range rows {
		if row.Overflow {
			overflowGroups[[3]int{row.EntryMappingID, row.EntryMappingVer, row.AgentGeneration}]++
		}
	}
	for _, attribution := range [][3]int{{10, 1, 4}, {20, 2, 5}} {
		if overflowGroups[attribution] != 1 {
			t.Fatalf("overflow group %v count=%d, all groups=%v", attribution, overflowGroups[attribution], overflowGroups)
		}
	}
}

type Omit struct{}

func TestRingEvictionAndEncryptedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 42, "machine-secret")
	if err != nil {
		t.Fatal(err)
	}
	h := time.Now().UTC().Add(-73 * time.Hour).Truncate(time.Hour)
	row := Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 2, DestDomain: "plain.invalid", FactSource: "requested_domain", Sessions: 1}
	if err := r.Append(row); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		// Substring check (NU-6 M-3540): the previous assertion
		// compared the whole file content for equality with the
		// domain, which can never be true for a framed record —
		// the "no plaintext" guard was vacuous.
		if bytes.Contains(b, []byte(row.DestDomain)) {
			t.Fatal("plaintext domain found in ring")
		}
	}
	if _, err := r.ReadSlice([]int{2}, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := r.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rows, _ := r.ReadSlice([]int{2}, h, h.Add(time.Hour))
	if len(rows) != 0 {
		t.Errorf("old row survived time eviction")
	}
}

func TestRingAppendFailureLeavesNoRecordAndPreservesByteCount(t *testing.T) {
	parent := t.TempDir()
	blocker := filepath.Join(parent, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("block"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := NewRing(parent, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	r.dir = blocker
	before := r.DiskBytes()
	err = r.Append(Row{WindowStartUTC: time.Now().UTC().Format(time.RFC3339), UserID: 1, FactSource: "requested_ip"})
	if err == nil {
		t.Fatal("Append unexpectedly succeeded in a file path")
	}
	if got := r.DiskBytes(); got != before {
		t.Fatalf("byte counter changed after failed append: got=%d want=%d", got, before)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(blocker) {
		t.Fatalf("failed append left ring files: %v", entries)
	}
}

func TestRingAppendFailureAccountsForUndeletedTempFile(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	r.renameFile = func(string, string) error { return errors.New("injected rename failure") }
	r.removeFile = func(string) error { return errors.New("injected remove failure") }
	err = r.Append(Row{WindowStartUTC: time.Now().UTC().Format(time.RFC3339), UserID: 1, FactSource: "requested_ip"})
	if err == nil {
		t.Fatal("Append unexpectedly succeeded")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var actualBytes int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().IsRegular() {
			actualBytes += info.Size()
		}
	}
	if actualBytes == 0 {
		t.Fatal("injected cleanup failure did not leave a temp file")
	}
	if got := r.DiskBytes(); got != actualBytes {
		t.Fatalf("byte counter=%d, actual residue=%d", got, actualBytes)
	}
}

func TestPinnedRowSurvivesRetentionEviction(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 42, "machine-secret")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-Retention + 2*time.Hour).Truncate(time.Hour)
	pinnedRow := Row{WindowStartUTC: old.Format(time.RFC3339), NodeID: 1, UserID: 2, DestDomain: "pinned.example", FactSource: "requested_domain", Sessions: 1}
	unpinnedRow := Row{WindowStartUTC: old.Format(time.RFC3339), NodeID: 1, UserID: 3, DestDomain: "unpinned.example", FactSource: "requested_domain", Sessions: 1}
	if err := r.Append(pinnedRow); err != nil {
		t.Fatal(err)
	}
	if err := r.Append(unpinnedRow); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	staleMtime := now.Add(-Retention - time.Hour)
	for _, entry := range entries {
		if err := os.Chtimes(filepath.Join(dir, entry.Name()), staleMtime, staleMtime); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.PinSlice("retention-test", []int{2}, old, old.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	r.mu.Lock()
	err = r.evictLocked(now)
	r.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	pinnedRows, err := r.ReadSlice([]int{2}, old, old.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(pinnedRows) != 1 || pinnedRows[0].DestDomain != pinnedRow.DestDomain {
		t.Fatalf("pinned row did not survive retention eviction: %+v", pinnedRows)
	}
	unpinnedRows, err := r.ReadSlice([]int{3}, old, old.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(unpinnedRows) != 0 {
		t.Fatalf("unpinned row should have been evicted, got %d rows", len(unpinnedRows))
	}
}

func TestPersistedPinSurvivesRestartAndProtectsWindow(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 42, "machine-secret")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-Retention + 2*time.Hour).Truncate(time.Hour)
	row := Row{WindowStartUTC: old.Format(time.RFC3339), NodeID: 1, UserID: 2, DestDomain: "persisted.example", FactSource: "requested_domain"}
	if err := r.Append(row); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("ring entries=%d err=%v", len(entries), err)
	}
	staleMtime := now.Add(-Retention - time.Hour)
	if err := os.Chtimes(filepath.Join(dir, entries[0].Name()), staleMtime, staleMtime); err != nil {
		t.Fatal(err)
	}
	if err := r.PinSlice("restart-command", []int{2}, old, old.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, pinStateFilename))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("pin state mode = %04o, want 0600", info.Mode().Perm())
	}
	ciphertext, err := os.ReadFile(filepath.Join(dir, pinStateFilename))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("restart-command")) || bytes.Contains(ciphertext, []byte("persisted.example")) {
		t.Fatal("pin state contains plaintext identifiers")
	}

	restarted, err := NewRing(dir, 42, "machine-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rows, err := restarted.ReadSlice([]int{2}, old, old.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DestDomain != row.DestDomain {
		t.Fatalf("persisted pin did not protect window after restart: %+v", rows)
	}
}

func TestPinSliceRejectsWindowOlderThanRetention(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-Retention - time.Second)
	if err := r.PinSlice("too-old", []int{1}, old, old.Add(time.Hour)); err == nil {
		t.Fatal("PinSlice accepted a window outside ring retention")
	}
	if len(r.pinSpecs) != 0 {
		t.Fatalf("rejected window was pinned: %+v", r.pinSpecs)
	}
}

func TestPinSliceDoesNotExtendExistingPin(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := HourStart(time.Now())
	end := start.Add(time.Hour)
	if err := r.PinSlice("same-command", []int{1}, start, end); err != nil {
		t.Fatal(err)
	}
	// The key comes from the production helper (NU-6 M-3545),
	// not a hand-copied format string that drifts from pinKey.
	key := r.pinKey("same-command", start, end)
	firstUntil := r.pinSpecs[key].until
	time.Sleep(10 * time.Millisecond)
	if err := r.PinSlice("same-command", []int{1}, start, end); err != nil {
		t.Fatal(err)
	}
	if got := r.pinSpecs[key].until; !got.Equal(firstUntil) {
		t.Fatalf("pin expiry extended: first=%s second=%s", firstUntil, got)
	}
	// A re-pin naming a DIFFERENT user set is refused (NU-6
	// M-3477): the idempotency key is command+window, and the
	// pin used to silently keep serving the first set.
	if err := r.PinSlice("same-command", []int{1, 2}, start, end); err == nil {
		t.Fatal("re-pin with a different user set was silently accepted")
	}
	if got := r.pinSpecs[key].until; !got.Equal(firstUntil) {
		t.Fatalf("pin expiry changed by refused re-pin: first=%s got=%s", firstUntil, got)
	}
	if r.pinSpecs[key].users[2] {
		t.Fatal("refused re-pin changed the first pin's user set")
	}
}

func TestPinSliceExistingLivePinBypassesRetentionGuard(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-Retention - time.Hour).Truncate(time.Hour)
	end := start.Add(time.Hour)
	key := r.pinKey("existing-old", start, end)
	until := time.Now().UTC().Add(PinTTL)
	r.pins[key] = until
	r.pinSpecs[key] = &pinSpec{
		commandID: "existing-old", start: start, end: end,
		users: map[int]bool{1: true}, until: until, payload: []byte("persisted"),
	}
	r.mu.Lock()
	err = r.savePinsLocked()
	r.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Same user set as the stored pin: a re-pin with a different
	// set is refused since NU-6 M-3477 (see
	// TestPinSliceDoesNotExtendExistingPin).
	if err := r.PinSlice("existing-old", []int{1}, start, end); err != nil {
		t.Fatalf("live existing pin was rejected past retention: %v", err)
	}
	if got := r.pinSpecs[key].until; !got.Equal(until) {
		t.Fatalf("existing pin expiry changed: got=%s want=%s", got, until)
	}
	if _, ok := r.PinPayload("existing-old", start, end); !ok {
		t.Fatal("existing persisted payload was lost during idempotent re-pin")
	}
	if err := r.PinSlice("fresh-old", []int{1}, start, end); err == nil {
		t.Fatal("fresh pin past retention boundary was accepted")
	}
}

func TestEvictionResyncCountsLivePinStateAndPayload(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := HourStart(time.Now())
	if err := r.PinSlice("live-pin", []int{1}, start, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("persisted-freeze-payload"), 128)
	if _, err := r.StorePinPayload("live-pin", start, start.Add(time.Hour), payload); err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(dir, pinStateFilename)
	stale := time.Now().Add(-Retention - time.Hour)
	if err := os.Chtimes(pinPath, stale, stale); err != nil {
		t.Fatal(err)
	}
	if err := r.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(pinPath)
	if err != nil {
		t.Fatalf("live pin state was evicted: %v", err)
	}
	gotPayload, ok := r.PinPayload("live-pin", start, start.Add(time.Hour))
	if !ok || !bytes.Equal(gotPayload, payload) {
		t.Fatal("persisted payload was lost during eviction resync")
	}
	var actualBytes int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		entryInfo, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if entryInfo.Mode().IsRegular() {
			actualBytes += entryInfo.Size()
		}
	}
	if info.Size() == 0 || r.DiskBytes() != actualBytes {
		t.Fatalf("resynced bytes=%d directory bytes=%d pin state bytes=%d", r.DiskBytes(), actualBytes, info.Size())
	}
}

func TestKeyDerivationAndEncryptDecrypt(t *testing.T) {
	k1, _ := DeriveKey(99, "secret")
	k2, _ := DeriveKey(99, "secret")
	if k1 != k2 {
		t.Fatal("derivation not deterministic")
	}
	ct, err := Encrypt(k1, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Decrypt(k2, ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "payload" {
		t.Fatal("roundtrip mismatch")
	}
}

func TestFreezeClientSuccessAndNoPrecommandTraffic(t *testing.T) {
	dir := t.TempDir()
	r, _ := NewRing(dir, 7, "token")
	h := HourStart(time.Now())
	row := Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 3, UserID: 5, AgentGeneration: 1, DestDomain: "freeze.invalid", DestPort: 443, FactSource: "requested_domain", Sessions: 1, Category: ""}
	if err := r.Append(row); err != nil {
		t.Fatal(err)
	}
	// Handler counters are atomic (NU-6 M-3552): the handler runs
	// on server goroutines and the plain ints raced with the test
	// goroutine's reads.
	var slicePosts, acked, commands atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			commands.Add(1)
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 1, UserIDs: []int{5}, EntryMappingID: 2, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case "/api/v2/diagnostics/dest/slices":
			slicePosts.Add(1)
			var p struct {
				SHA256 string `json:"sha256"`
				Rows   []Row  `json:"rows"`
			}
			_ = json.NewDecoder(rq.Body).Decode(&p)
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 2, ReceivedRows: len(p.Rows), HashOK: p.SHA256 == CanonicalHash(p.Rows)})
		default:
			if len(rq.URL.Path) > len("/api/v2/diagnostics/dest/commands/") {
				acked.Add(1)
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 7, 3, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if slicePosts.Load() != 1 || acked.Load() != 1 {
		t.Errorf("posts=%d acked=%d", slicePosts.Load(), acked.Load())
	}
	if commands.Load() != 1 {
		t.Errorf("command polls=%d, want 1", commands.Load())
	}
}

func TestFreezeHashMismatchRetriesThenAckFailed(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	// The setup Append is checked (NU-6 M-3572): discarding its
	// error made later assertions fail for the wrong reason when
	// the fixture row was never written.
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1"}); err != nil {
		t.Fatal(err)
	}
	attempts, failed := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch {
		case rq.URL.Path == "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 3, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case rq.URL.Path == "/api/v2/diagnostics/dest/slices":
			attempts++
			_ = json.NewEncoder(w).Encode(SliceReply{HashOK: false})
		default:
			failed++
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 {
		t.Errorf("attempts=%d want 3", attempts)
	}
	if failed != 1 {
		t.Errorf("failed ack=%d want 1", failed)
	}
}

func TestReadSliceAndFreezeUploadEmptyArray(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	rows, err := r.ReadSlice([]int{5}, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rows == nil || len(rows) != 0 {
		t.Fatalf("empty slice = %#v, want non-nil empty slice", rows)
	}
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 42, UserIDs: []int{5}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case "/api/v2/diagnostics/dest/slices":
			body, _ = io.ReadAll(rq.Body)
			var p struct {
				RowCount int    `json:"row_count"`
				SHA256   string `json:"sha256"`
				Rows     []Row  `json:"rows"`
			}
			_ = json.Unmarshal(body, &p)
			_ = json.NewEncoder(w).Encode(SliceReply{HashOK: p.RowCount == 0 && p.Rows != nil && len(p.Rows) == 0 && p.SHA256 == CanonicalHash([]Row{})})
		default:
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 3, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if string(body) == "" || !bytes.Contains(body, []byte(`"rows":[]`)) || bytes.Contains(body, []byte(`"rows":null`)) {
		t.Fatalf("empty upload rows shape: %s", body)
	}
}

func TestFreezeCommandNodeScopeAcksFailedWithoutPin(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	posts, acks := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 7, NodeID: 9, UserIDs: []int{2}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case "/api/v2/diagnostics/dest/slices":
			posts++
			w.WriteHeader(http.StatusOK)
		default:
			acks++
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 3, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	pins := len(r.pinSpecs)
	r.mu.Unlock()
	// Since NU-6 M-3435 the wrong-node command is answered with a
	// failed ack (so the panel stops re-issuing it) instead of
	// being silently skipped; it still creates no pin and uploads
	// no slice.
	if posts != 0 || acks != 1 || pins != 0 {
		t.Fatalf("wrong-node command side effects: posts=%d acks=%d pins=%d", posts, acks, pins)
	}
}

func TestFreezeAckFailureKeepsPinAndAckPrecedesUnpin(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	// The setup Append is checked (NU-6 M-3541), like M-3571.
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), UserID: 5, FactSource: "requested_ip"}); err != nil {
		t.Fatal(err)
	}
	ackCalls, pinPresentAtAck := 0, false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 15, UserIDs: []int{5}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case "/api/v2/diagnostics/dest/slices":
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 15, HashOK: true})
		default:
			ackCalls++
			r.mu.Lock()
			pinPresentAtAck = len(r.pinSpecs) == 1
			r.mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 3, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(t.Context()); err == nil {
		t.Fatal("expected ack error")
	}
	r.mu.Lock()
	pinsAfter := len(r.pinSpecs)
	r.mu.Unlock()
	if ackCalls != 1 || !pinPresentAtAck || pinsAfter != 1 {
		t.Fatalf("ack ordering/pin preservation: calls=%d present_at_ack=%v pins_after=%d", ackCalls, pinPresentAtAck, pinsAfter)
	}
}

func TestFreezeExistingSliceHashMismatchRetriesAndFails(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	attempts, acks := 0, 0
	var ackBody struct {
		Status  string `json:"status"`
		SliceID int    `json:"slice_id"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/slices":
			attempts++
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 77, ExistingSlice: true, HashOK: false})
		default:
			acks++
			_ = json.NewDecoder(rq.Body).Decode(&ackBody)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	cmd := FreezeCommand{CommandID: 33, UserIDs: []int{2}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}
	if err := c.process(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 || acks != 1 || ackBody.Status != "failed" {
		t.Fatalf("existing slice hash mismatch: attempts=%d acks=%d ack=%+v", attempts, acks, ackBody)
	}
	if len(r.pinSpecs) != 0 {
		t.Fatalf("pin remained after delivered failed ack: %+v", r.pinSpecs)
	}
	restarted, err := NewRing(r.Dir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.pinSpecs) != 0 {
		t.Fatalf("unpin was not persisted: %+v", restarted.pinSpecs)
	}
}

func TestFreezeRetryAfterResponseLossReuploadsIdenticalPayload(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), UserID: 4, DestIP: "192.0.2.4", FactSource: "requested_ip"}); err != nil {
		t.Fatal(err)
	}
	var requestBodies [][]byte
	var posts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{
				CommandID: 31, UserIDs: []int{4}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339),
			}}})
		case "/api/v2/diagnostics/dest/slices":
			body, _ := io.ReadAll(rq.Body)
			requestBodies = append(requestBodies, body)
			posts++
			if posts == 1 {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			var payload freezeSlicePayload
			_ = json.Unmarshal(body, &payload)
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 31, HashOK: payload.SHA256 == CanonicalHash(payload.Rows)})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	cmd := FreezeCommand{CommandID: 31, UserIDs: []int{4}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}
	if err := c.process(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
	if len(requestBodies) < 2 {
		t.Fatalf("upload attempts=%d, want response-loss retry", len(requestBodies))
	}
	if !bytes.Equal(requestBodies[0], requestBodies[1]) {
		t.Fatalf("retry payload changed:\nfirst: %s\nretry: %s", requestBodies[0], requestBodies[1])
	}
}

func TestFreezeRestoredPinRetriesPersistedPayload(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), UserID: 8, DestIP: "198.51.100.8", FactSource: "requested_ip"}); err != nil {
		t.Fatal(err)
	}
	var firstRunBodies [][]byte
	var retryRestarted bool
	var ackCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/slices":
			body, _ := io.ReadAll(rq.Body)
			if retryRestarted {
				firstRunBodies = append(firstRunBodies, body)
				var payload freezeSlicePayload
				_ = json.Unmarshal(body, &payload)
				_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 88, HashOK: payload.SHA256 == CanonicalHash(payload.Rows)})
			} else {
				firstRunBodies = append(firstRunBodies, body)
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		case "/api/v2/diagnostics/dest/commands/32/ack":
			ackCalls++
			if !retryRestarted {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	cmd := FreezeCommand{CommandID: 32, UserIDs: []int{8}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}
	if err := c.process(t.Context(), cmd); err == nil {
		t.Fatal("expected failed terminal ack to retain pin")
	}
	if len(firstRunBodies) != 3 || len(r.pinSpecs) != 1 {
		t.Fatalf("pre-restart attempts=%d pins=%d, want 3 and 1", len(firstRunBodies), len(r.pinSpecs))
	}
	for i := 1; i < len(firstRunBodies); i++ {
		if !bytes.Equal(firstRunBodies[0], firstRunBodies[i]) {
			t.Fatalf("pre-restart retry %d changed payload", i)
		}
	}
	persisted, ok := r.PinPayload("32", h, h.Add(time.Hour))
	if !ok || !bytes.Equal(persisted, firstRunBodies[0]) {
		t.Fatal("freeze payload was not persisted with the pin")
	}
	restarted, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	retryRestarted = true
	c = NewFreezeClient(server.URL, "token", 1, 1, 1, restarted)
	c.SetHTTPClient(server.Client())
	if err := c.process(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
	if len(firstRunBodies) != 4 || !bytes.Equal(firstRunBodies[0], firstRunBodies[3]) {
		t.Fatalf("post-restart retry payload differed: first=%s restored=%s", firstRunBodies[0], firstRunBodies[len(firstRunBodies)-1])
	}
	if ackCalls != 2 || len(restarted.pinSpecs) != 0 {
		t.Fatalf("terminal ack/pin cleanup: ack_calls=%d pins=%d", ackCalls, len(restarted.pinSpecs))
	}
}

func TestFreezeSliceIDWithoutExistingSliceOrHashIsRejected(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	attempts, failedAcks := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/slices":
			attempts++
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 91, HashOK: false})
		default:
			failedAcks++
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	cmd := FreezeCommand{CommandID: 39, UserIDs: []int{2}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}
	if err := c.process(t.Context(), cmd); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 || failedAcks != 1 {
		t.Fatalf("unverified slice handling: attempts=%d failed_acks=%d, want 3 and 1", attempts, failedAcks)
	}
}

func TestFreezeCancelledContextUsesFreshAckContext(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	acks := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		if rq.URL.Path != "/api/v2/diagnostics/dest/commands/34/ack" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		acks++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd := FreezeCommand{CommandID: 34, UserIDs: []int{2}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}
	if err := c.process(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	if acks != 1 || len(r.pinSpecs) != 0 {
		t.Fatalf("cancelled-context terminal ack: acks=%d pins=%d", acks, len(r.pinSpecs))
	}
}

func TestFreezeFailedTerminalAckKeepsPin(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		if rq.URL.Path != "/api/v2/diagnostics/dest/commands/35/ack" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd := FreezeCommand{CommandID: 35, UserIDs: []int{2}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}
	if err := c.process(ctx, cmd); err == nil {
		t.Fatal("expected terminal failed-ack error")
	}
	if len(r.pinSpecs) != 1 {
		t.Fatalf("failed terminal ack released pin: %+v", r.pinSpecs)
	}
}

func TestReadSliceCorruptWindowRecordReturnsError(t *testing.T) {
	dir := t.TempDir()
	r, _ := NewRing(dir, 1, "token")
	h := HourStart(time.Now())
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), UserID: 1, FactSource: "requested_ip"}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("ring entries=%d", len(entries))
	}
	if err := os.WriteFile(filepath.Join(dir, entries[0].Name()), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadSlice(nil, h, h.Add(time.Hour)); err == nil {
		t.Fatal("corrupt in-window record was silently skipped")
	}
}

func TestRingHardCapReturnsErrRingFullWhenAllCandidatesPinned(t *testing.T) {
	dir := t.TempDir()
	h := HourStart(time.Now())
	row := Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1"}
	encoded, _ := json.Marshal(row)
	// The frame size is measured through the real Encrypt path
	// (NU-6 M-3543): the nonce/tag overhead used to be hardcoded
	// as 12+16, which silently breaks if the AEAD ever changes.
	frame, err := Encrypt([32]byte{}, encoded)
	if err != nil {
		t.Fatal(err)
	}
	recordSize := int64(len(frame))
	name := fmt.Sprintf("%020d-%08d-%08d-%08d.bin", h.Unix(), 1, 1, time.Now().UnixNano())
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, name), Capacity-recordSize+1); err != nil {
		t.Fatal(err)
	}
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.PinSlice("full-ring", []int{1}, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := r.Append(row); !errors.Is(err, ErrRingFull) {
		t.Fatalf("Append error=%v want ErrRingFull", err)
	}
	stats := r.Stats()
	if stats.Bytes > Capacity || stats.Dropped != 1 {
		t.Fatalf("ring stats after rejected append: %+v", stats)
	}
}

func TestRingEvictionResyncsByteAccountingBeforeCapacityCheck(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	row := Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1"}
	if err := r.Append(row); err != nil {
		t.Fatal(err)
	}

	var appendedBytes int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		appendedBytes += info.Size()
	}
	fillerSize := Capacity - appendedBytes + 1
	if err := os.WriteFile(filepath.Join(dir, "out-of-band.bin"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, "out-of-band.bin"), fillerSize); err != nil {
		t.Fatal(err)
	}

	r.mu.Lock()
	r.currentBytes = 0
	r.mu.Unlock()
	if err := r.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	var actualBytes int64
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		actualBytes += info.Size()
	}
	if got := r.Stats().Bytes; got != actualBytes {
		t.Fatalf("ring byte accounting=%d, directory total=%d", got, actualBytes)
	}
	if actualBytes != fillerSize {
		t.Fatalf("directory total after capacity eviction=%d, want filler size %d", actualBytes, fillerSize)
	}

	if err := r.Append(row); !errors.Is(err, ErrRingFull) {
		t.Fatalf("Append error=%v want ErrRingFull after accounting resync", err)
	}
	// Dropped is 2 since NU-6 M-3451: the Evict above removed the
	// first record under capacity pressure (counted as dropped),
	// and this refused append is the second counted loss. The
	// pre-NU-6 expectation of 1 predates eviction drop counting.
	if got := r.Stats(); got.Bytes != actualBytes || got.Dropped != 2 {
		t.Fatalf("ring stats after rejected append: %+v, want bytes=%d and dropped=2", got, actualBytes)
	}
}

func TestPinPayloadWriteRefusedAtFullRing(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := HourStart(time.Now())
	if err := r.PinSlice("full-payload", []int{1}, start, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fillerSize := Capacity - r.DiskBytes()
	fillerPath := filepath.Join(dir, ".folded-capacity.log")
	if err := os.WriteFile(fillerPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(fillerPath, fillerSize); err != nil {
		t.Fatal(err)
	}
	if err := r.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if got := r.DiskBytes(); got != Capacity {
		t.Fatalf("ring bytes=%d, want full capacity %d", got, Capacity)
	}
	if _, err := r.StorePinPayload("full-payload", start, start.Add(time.Hour), []byte("payload")); !errors.Is(err, ErrRingFull) {
		t.Fatalf("StorePinPayload error=%v, want ErrRingFull", err)
	}
	if _, ok := r.PinPayload("full-payload", start, start.Add(time.Hour)); ok {
		t.Fatal("refused payload was retained in pin state")
	}
	if got := r.DiskBytes(); got != Capacity {
		t.Fatalf("ring byte accounting after refused payload=%d, want %d", got, Capacity)
	}
	if got := regularDirectoryBytes(t, dir); got != Capacity {
		t.Fatalf("directory bytes after refused payload=%d, want %d", got, Capacity)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pins-") {
			t.Fatalf("refused pin write left temporary file %q", entry.Name())
		}
	}
}

func TestPinStateReplacementAdmissionCountsOldAndTemporaryFiles(t *testing.T) {
	start := HourStart(time.Now())
	end := start.Add(time.Hour)
	shadow, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := shadow.PinSlice("first-pin", []int{1}, start, end); err != nil {
		t.Fatal(err)
	}
	if err := shadow.PinSlice("second-pin", []int{1}, start, end); err != nil {
		t.Fatal(err)
	}
	newSize := shadow.DiskBytes()

	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.PinSlice("first-pin", []int{1}, start, end); err != nil {
		t.Fatal(err)
	}
	oldSize := r.DiskBytes()
	freeBytes := newSize - oldSize + 1
	if newSize <= freeBytes {
		t.Fatalf("fixture cannot distinguish replacement overlap: old=%d new=%d free=%d", oldSize, newSize, freeBytes)
	}
	fillerSize := Capacity - oldSize - freeBytes
	fillerPath := filepath.Join(dir, ".folded-capacity.log")
	if err := os.WriteFile(fillerPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(fillerPath, fillerSize); err != nil {
		t.Fatal(err)
	}
	if err := r.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := r.PinSlice("second-pin", []int{1}, start, end); !errors.Is(err, ErrRingFull) {
		t.Fatalf("PinSlice replacement error=%v, want ErrRingFull", err)
	}
	if _, exists := r.pinSpecs[r.pinKey("second-pin", start, end)]; exists {
		t.Fatal("refused pin was retained in memory")
	}
	wantBytes := oldSize + fillerSize
	if got := r.DiskBytes(); got != wantBytes || got > Capacity {
		t.Fatalf("ring bytes after refused replacement=%d, want %d and <= capacity", got, wantBytes)
	}
	if got := regularDirectoryBytes(t, dir); got != wantBytes {
		t.Fatalf("directory bytes after refused replacement=%d, want %d", got, wantBytes)
	}
}

func TestReadFoldedHashesCountsLargeLogWithBoundedRuns(t *testing.T) {
	dir := t.TempDir()
	g := groupKey{Node: 1, User: 2, Hour: HourStart(time.Now()).Format(time.RFC3339)}
	logPath := filepath.Join(dir, foldedLogName(g))
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096*foldedHashSize)
	const entries, unique = 200_000, 50_000
	for base := 0; base < entries; {
		n := len(buf) / foldedHashSize
		if entries-base < n {
			n = entries - base
		}
		for i := 0; i < n; i++ {
			value := uint32((base + i) % unique)
			offset := i * foldedHashSize
			buf[offset] = byte(value)
			buf[offset+1] = byte(value >> 8)
			buf[offset+2] = byte(value >> 16)
			buf[offset+3] = byte(value >> 24)
		}
		if _, err := f.Write(buf[:n*foldedHashSize]); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		base += n
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	size, err := r.foldedLogSize(g)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.readFoldedHashes(g, size, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != unique {
		t.Fatalf("distinct hash count=%d, want %d", got, unique)
	}
	if gotBytes := r.DiskBytes(); gotBytes != size {
		t.Fatalf("ring bytes after temporary runs=%d, want source log size %d", gotBytes, size)
	}
	entriesOnDisk, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entriesOnDisk {
		if strings.HasPrefix(entry.Name(), ".folded-run-") {
			t.Fatalf("temporary sorted run remains after count: %s", entry.Name())
		}
	}
}

func regularDirectoryBytes(t *testing.T, dir string) int64 {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total
}

func TestEvidenceQualityMergesByMinimum(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	obs := Observation{Window: h, UserID: 1, DestDomain: "quality.example", FactSource: "requested_domain", EvidenceQuality: 1}
	a.Record(obs)
	obs.EvidenceQuality = 0
	a.Record(obs)
	obs.EvidenceQuality = 1
	a.Record(obs)
	for _, row := range a.rows {
		if row.EvidenceQuality != 0 {
			t.Fatalf("quality merged to %d, want minimum 0", row.EvidenceQuality)
		}
	}
}

func TestAggregatorKeyIncludesAgentGeneration(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	for _, generation := range []int{1, 2} {
		a.Record(Observation{Window: h, UserID: 1, DestDomain: "generation.example", FactSource: "requested_domain", AgentGeneration: generation, Sessions: 1})
	}
	if len(a.rows) != 2 {
		t.Fatalf("same destination in two generations produced %d row keys", len(a.rows))
	}
}

func TestFreezePollOnceConcurrentCallReturnsImmediately(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	// The handler may be entered more than once across retries;
	// close(entered) is once-guarded and the counter is atomic
	// (NU-6 M-3561, same defect class as M-3552).
	var enteredOnce sync.Once
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		calls.Add(1)
		enteredOnce.Do(func() { close(entered) })
		<-release
		_ = json.NewEncoder(w).Encode(FreezePoll{})
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 3, 1, DisabledRing())
	c.SetHTTPClient(server.Client())
	firstDone := make(chan error, 1)
	go func() { firstDone <- c.PollOnce(t.Context()) }()
	<-entered
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("concurrent poll made %d HTTP requests, want 1", calls.Load())
	}
}

func TestFreezeStopWaitsForInFlightUploadAndAck(t *testing.T) {
	enteredUpload := make(chan struct{})
	releaseUpload := make(chan struct{})
	ackFinished := make(chan struct{})
	// The upload/ack handlers can be re-entered by retries, so
	// the signal closes are once-guarded (NU-6 M-3567/M-3568).
	var enteredOnce, ackOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			h := HourStart(time.Now())
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{
				CommandID: 61, UserIDs: []int{2}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339),
			}}})
		case "/api/v2/diagnostics/dest/slices":
			enteredOnce.Do(func() { close(enteredUpload) })
			<-releaseUpload
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 61, HashOK: true})
		default:
			ackOnce.Do(func() { close(ackFinished) })
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	pollFinished := make(chan error, 1)
	go func() { pollFinished <- c.PollOnce(t.Context()) }()
	<-enteredUpload
	stopFinished := make(chan struct{})
	go func() {
		c.Stop()
		close(stopFinished)
	}()
	// Deterministic ordering instead of a wall-clock negative
	// assertion (NU-6 M-3569): the upload handler is blocked on
	// releaseUpload, which only this goroutine closes, so neither
	// PollOnce nor Stop can complete before it is closed — any
	// completion observed here is a real ordering violation, not
	// a scheduling race.
	select {
	case <-stopFinished:
		t.Fatal("Stop returned before the in-flight upload resolved")
	default:
	}
	select {
	case err := <-pollFinished:
		t.Fatalf("PollOnce returned (%v) while its upload was still blocked", err)
	default:
	}
	close(releaseUpload)
	select {
	case <-stopFinished:
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return after the in-flight ack")
	}
	// Stop returned, so the ack must already have finished: the
	// in-flight count Stop waits on only drains after process()
	// completes its ack.
	select {
	case <-ackFinished:
	default:
		t.Fatal("Stop returned before the in-flight ack finished")
	}
	if err := <-pollFinished; err != nil {
		t.Fatal(err)
	}
}

func TestFreezePollOnceAfterStopDoesNothing(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(FreezePoll{})
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, DisabledRing())
	c.SetHTTPClient(server.Client())
	c.Stop()
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatalf("PollOnce after Stop made %d HTTP requests", calls.Load())
	}
}

func TestFreezeStartEvictsRetentionWithoutWrites(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	old := HourStart(time.Now().Add(-Retention - time.Hour))
	if err := r.Append(Row{WindowStartUTC: old.Format(time.RFC3339), UserID: 1, FactSource: "requested_ip"}); err != nil {
		t.Fatal(err)
	}
	c := NewFreezeClient("http://127.0.0.1:1", "token", 1, 1, 1, r)
	c.SetPollInterval(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	c.Start(ctx)
	cancel()
	c.Stop()
	rows, err := r.ReadSlice(nil, old, old.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("Start did not evict expired row: %d rows", len(rows))
	}
}

func TestFreezeEvictionStepEvictsRowsAddedAfterStart(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		_ = json.NewEncoder(w).Encode(FreezePoll{})
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.Start(ctx)
	defer c.Stop()
	old := HourStart(time.Now().Add(-Retention - time.Hour))
	if err := r.Append(Row{WindowStartUTC: old.Format(time.RFC3339), UserID: 1, FactSource: "requested_ip"}); err != nil {
		t.Fatal(err)
	}
	// The eviction step the ticker runs is invoked directly
	// (NU-6 M-3570): the previous shape polled DiskBytes against
	// a 1-second wall-clock deadline and flaked under load.
	c.evictRetention()
	if got := r.DiskBytes(); got != 0 {
		t.Fatalf("eviction step did not evict expired row; ring bytes=%d", got)
	}
}

func TestAggregatorBudgetCapFoldsStatsAndOverflow(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	normalRowLimit := (MemoryBudget - overflowReserve - FlushWorkspaceReserve - rowMemoryCost) / rowMemoryCost
	for i := 0; i < normalRowLimit; i++ {
		a.Record(Observation{Window: h, UserID: 9, DestDomain: fmt.Sprintf("budget-%d.example", i), FactSource: "requested_domain", Sessions: 1, Established: 2, DialFail: 3, BytesUp: 4, BytesDown: 5})
	}
	folded := Observation{Window: h, UserID: 9, DestDomain: "folded-one.example", FactSource: "requested_domain", Sessions: 1, Established: 2, DialFail: 3, BytesUp: 4, BytesDown: 5}
	a.Record(folded)
	a.Record(folded)
	folded.DestDomain = "folded-two.example"
	a.Record(folded)
	if len(a.rows) != normalRowLimit {
		t.Fatalf("retained rows=%d want %d", len(a.rows), normalRowLimit)
	}
	if a.memoryBytes > MemoryBudget {
		t.Fatalf("tracked memory=%d exceeds budget=%d", a.memoryBytes, MemoryBudget)
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice([]int{9}, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var overflow *Row
	for i := range rows {
		if rows[i].Overflow {
			overflow = &rows[i]
			break
		}
	}
	if overflow == nil {
		t.Fatal("missing overflow row")
	}
	omitted := int64(normalRowLimit - TopK + 2)
	observationsOmitted := int64(normalRowLimit - TopK + 3)
	if overflow.OmittedCount != omitted || overflow.Sessions != observationsOmitted || overflow.Established != observationsOmitted*2 || overflow.DialFail != observationsOmitted*3 || overflow.BytesUp != observationsOmitted*4 || overflow.BytesDown != observationsOmitted*5 {
		t.Fatalf("overflow accounting mismatch: %+v, omitted=%d", *overflow, omitted)
	}
}

func TestAggregatorWorkspaceReserveChargedFromConstruction(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	stats := a.Stats()
	want := FlushWorkspaceReserve + rowMemoryCost
	if a.memoryBytes != want || stats.MemoryBytes != want {
		t.Fatalf("construction charge=%d stats=%d, want workspace plus spill group=%d", a.memoryBytes, stats.MemoryBytes, want)
	}
	if stats.MemoryBudgetBytes != MemoryBudget || stats.FlushWorkspaceReserveBytes != FlushWorkspaceReserve {
		t.Fatalf("budget stats=%+v", stats)
	}
}

func TestAggregatorChargeCapSpillsLogAndTruncationMarker(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	r.foldedLogLimit = 1
	a := NewAggregator(r, 1, 1)
	for a.memoryBytes < MemoryBudget {
		if !a.chargeLocked(rowMemoryCost) {
			t.Fatalf("could not fill charge ledger: %d/%d", a.memoryBytes, MemoryBudget)
		}
	}
	if a.memoryBytes != MemoryBudget {
		t.Fatalf("filled charge ledger=%d, want %d", a.memoryBytes, MemoryBudget)
	}
	checkCap := func(step string) {
		t.Helper()
		if a.memoryBytes > MemoryBudget {
			t.Fatalf("%s: tracked memory=%d exceeds budget=%d", step, a.memoryBytes, MemoryBudget)
		}
	}
	h := HourStart(time.Now())
	a.Record(Observation{Window: h, UserID: 1, DestDomain: "spill-a.example", FactSource: "requested_domain"})
	checkCap("new folded group")
	if _, ok := a.foldedLogGroups[a.spillGroup]; !ok {
		t.Fatalf("refused folded group was not routed to spill group: %v", a.foldedLogGroups)
	}
	if _, ok := a.foldedLogGroups[groupKey{Node: 1, User: 1, Hour: h.Format(time.RFC3339), AgentGeneration: 1}]; ok {
		t.Fatal("refused per-group folded log was created")
	}
	a.Record(Observation{Window: h, UserID: 1, DestDomain: "spill-b.example", FactSource: "requested_domain"})
	checkCap("truncated marker")
	stats := a.Stats()
	if len(stats.TruncatedGroups) != 1 || stats.TruncatedGroups[0].WindowStartUTC != a.spillGroup.Hour {
		t.Fatalf("truncation marker was not recorded in spill entry: %+v", stats.TruncatedGroups)
	}
	if got, err := os.Stat(filepath.Join(r.dir, foldedLogName(a.spillGroup))); err != nil || got.Size() != foldedHashSize {
		t.Fatalf("spill log after cap refusal: stat=%v err=%v", got, err)
	}
}

func TestAggregatorSpillFoldedKeysAreNotSerialized(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	fillAggregatorMemoryToCap(t, a)
	h := HourStart(time.Now())
	for _, domain := range []string{"spill-one.example", "spill-two.example"} {
		a.Record(Observation{Window: h, UserID: 1, DestDomain: domain, FactSource: "requested_domain"})
	}

	if _, ok := a.foldedLogGroups[a.spillGroup]; !ok {
		t.Fatal("folded keys were not redirected to the shared spill group")
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice(nil, time.Time{}, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.NodeID == 0 || row.UserID == 0 || row.WindowStartUTC == a.spillGroup.Hour {
			t.Fatalf("spill group was serialized as evidence: %+v", row)
		}
	}
	stats := a.Stats()
	if stats.SpilledOmittedKeys != 2 {
		t.Fatalf("spilled omitted-key count=%d, want 2", stats.SpilledOmittedKeys)
	}
	if stats.SpillGroup.NodeID != a.spillGroup.Node || stats.SpillGroup.UserID != a.spillGroup.User ||
		stats.SpillGroup.WindowStartUTC != a.spillGroup.Hour ||
		stats.SpillGroup.EntryMappingID != a.spillGroup.EntryMappingID {
		t.Fatalf("spill group identity missing from Stats: %+v", stats.SpillGroup)
	}
}

func fillAggregatorMemoryToCap(t *testing.T, a *Aggregator) {
	t.Helper()
	for a.memoryBytes < MemoryBudget {
		if !a.chargeLocked(rowMemoryCost) {
			t.Fatalf("could not fill charge ledger: %d/%d", a.memoryBytes, MemoryBudget)
		}
	}
	if a.memoryBytes != MemoryBudget {
		t.Fatalf("filled charge ledger=%d, want %d", a.memoryBytes, MemoryBudget)
	}
}

func TestAggregatorFoldedHashLogDeduplicatesAcrossFlush(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	g := groupKey{Node: 1, User: 1, Hour: h.Format(time.RFC3339), AgentGeneration: 1}
	fillAggregatorMemoryToCap(t, a)
	for _, domain := range []string{"logged-a.example", "logged-a.example", "logged-b.example"} {
		a.Record(Observation{Window: h, UserID: 1, DestDomain: domain, FactSource: "requested_domain"})
	}
	if len(a.foldedKeys[g]) != 0 || len(a.foldedLogGroups) != 1 {
		t.Fatalf("folded keys should be disk-backed at the memory cap: set=%d logs=%d", len(a.foldedKeys[g]), len(a.foldedLogGroups))
	}
	if a.memoryBytes != MemoryBudget {
		t.Fatalf("folded log exceeded memory budget: got %d want <= %d", a.memoryBytes, MemoryBudget)
	}
	logPath := filepath.Join(dir, foldedLogName(a.spillGroup))
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 3*foldedHashSize || r.DiskBytes() != info.Size() {
		t.Fatalf("folded log/accounting: size=%d ring bytes=%d", info.Size(), r.DiskBytes())
	}

	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	// Since NU-6 M-3520/M-3523 a successful Flush CONSUMES the
	// spill log and accumulates its distinct count: the log used
	// to be preserved forever, recounted on every Flush and
	// growing to the folded-log cap. Dedup across flushes is now
	// guaranteed by consume-once + accumulate — the total below
	// must stay 2 after a second Flush.
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Flush did not consume the spill folded log: stat err=%v", err)
	}
	if len(a.foldedLogGroups) != 0 {
		t.Fatal("Flush retained the consumed spill log group")
	}
	stats := a.Stats()
	if stats.SpilledOmittedKeys != 2 {
		t.Fatalf("spilled omitted-key count=%d, want 2", stats.SpilledOmittedKeys)
	}
	spillStart := time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)
	rows, err := r.ReadSlice([]int{a.spillGroup.User}, spillStart, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("spill log produced evidence rows: %+v", rows)
	}
	if got := r.DiskBytes(); got != 0 {
		t.Fatalf("ring byte accounting after spill consumption=%d, want 0", got)
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	if stats := a.Stats(); stats.SpilledOmittedKeys != 2 {
		t.Fatalf("second Flush double-counted spilled keys: count=%d, want 2", stats.SpilledOmittedKeys)
	}
}

func TestFoldedLogTruncationIsReportedAndMarked(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	r.foldedLogLimit = 2
	a := NewAggregator(r, 1, 1)
	fillAggregatorMemoryToCap(t, a)
	h := HourStart(time.Now())
	for _, domain := range []string{"truncate-a.example", "truncate-b.example", "truncate-c.example"} {
		a.Record(Observation{Window: h, UserID: 1, EntryMappingID: 17, EntryMappingVer: 4, DestDomain: domain, FactSource: "requested_domain"})
	}
	if _, err := r.appendFoldedHash(a.spillGroup, canonicalHash16("beyond-bound")); !errors.Is(err, ErrFoldedLogTruncated) {
		t.Fatalf("append beyond folded-log bound error=%v, want ErrFoldedLogTruncated", err)
	}
	stats := a.Stats()
	if len(stats.TruncatedGroups) != 1 || stats.TruncatedGroups[0].WindowStartUTC != a.spillGroup.Hour {
		t.Fatalf("truncated groups in Stats=%+v", stats.TruncatedGroups)
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	stats = a.Stats()
	if stats.SpilledOmittedKeys != 2 {
		t.Fatalf("spilled omitted-key count=%d, want 2", stats.SpilledOmittedKeys)
	}
	spillStart := time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)
	rows, err := r.ReadSlice([]int{a.spillGroup.User}, spillStart, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("truncated spill log produced evidence rows: %+v", rows)
	}
	canonical, err := CanonicalRows([]Row{{
		WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 1,
		EntryMappingID: 17, EntryMappingVer: 4, AgentGeneration: 1,
		Overflow: true, OmittedCount: 2,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(canonical, []byte(`"truncated"`)) {
		t.Fatalf("canonical overflow row includes non-schema truncation field: %s", canonical)
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		t.Fatalf("canonical rows start token=%v err=%v, want array", token, err)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		t.Fatalf("canonical row start token=%v err=%v, want object", token, err)
	}
	var keys []string
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		key, ok := token.(string)
		if !ok {
			t.Fatalf("canonical row key token=%T(%v), want string", token, token)
		}
		keys = append(keys, key)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
	}
	expectedKeys := []string{
		"window_start_utc", "node_id", "user_id", "agent_generation",
		"entry_mapping_id", "entry_mapping_version", "dest_domain", "dest_ip",
		"dest_port", "fact_source", "sessions", "established", "dial_fail",
		"bytes_up", "bytes_down", "evidence_quality", "overflow",
		"omitted_count", "category",
	}
	if len(keys) != len(expectedKeys) {
		t.Fatalf("canonical row fields=%v, want frozen schema fields in order %v", keys, expectedKeys)
	}
	for i := range expectedKeys {
		if keys[i] != expectedKeys[i] {
			t.Fatalf("canonical row fields=%v, want frozen schema fields in order %v", keys, expectedKeys)
		}
	}
}

func TestAggregatorFlushFailureRetriesOnlyUnappendedRows(t *testing.T) {
	dir := t.TempDir()
	h := HourStart(time.Now())
	fillerName := fmt.Sprintf("%020d-%08d-%08d-%08d.bin", h.Unix(), 1, 1, time.Now().UnixNano())
	row := Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1", Sessions: 1}
	encoded, _ := json.Marshal(row)
	// Measured through Encrypt, not a hardcoded 12+16 (NU-6
	// M-3544, same defect class as M-3543).
	frame, err := Encrypt([32]byte{}, encoded)
	if err != nil {
		t.Fatal(err)
	}
	frameSize := int64(len(frame))
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.PinSlice("flush-failure", []int{1}, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fillerSize := Capacity - frameSize + 1 - r.DiskBytes()
	if err := os.WriteFile(filepath.Join(dir, fillerName), []byte{}, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, fillerName), fillerSize); err != nil {
		t.Fatal(err)
	}
	if err := r.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	a.Record(Observation{Window: h, UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1", Sessions: 1})
	a.Record(Observation{Window: h, UserID: 1, FactSource: "requested_ip", DestIP: "2.2.2.2", Sessions: 1})
	beforeFlush := a.memoryBytes
	if err := a.Flush(); !errors.Is(err, ErrRingFull) {
		t.Fatalf("first flush error=%v want ErrRingFull", err)
	}
	if a.memoryBytes != beforeFlush {
		t.Fatalf("memory charge after failed flush=%d, want unchanged %d", a.memoryBytes, beforeFlush)
	}
	if err := os.Remove(filepath.Join(dir, fillerName)); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.currentBytes -= fillerSize
	r.mu.Unlock()
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice([]int{1}, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, got := range rows {
		counts[got.DestIP]++
	}
	if counts["1.1.1.1"] != 1 || counts["2.2.2.2"] != 1 {
		t.Fatalf("retry duplicated or lost rows: %+v", counts)
	}
}

func TestPinTTL(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	h := HourStart(time.Now())
	if err := r.PinSlice("ttl", []int{1}, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := r.ReleaseExpired(time.Now().UTC().Add(PinTTL + time.Minute)); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	n := len(r.pinSpecs)
	r.mu.Unlock()
	if n != 0 {
		t.Errorf("pin specs=%d want 0", n)
	}
}

func TestExpiredPinIsNotRestoredAfterRestart(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	if err := r.PinSlice("expired", []int{1}, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := r.ReleaseExpired(time.Now().UTC().Add(PinTTL + time.Minute)); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.pinSpecs) != 0 {
		t.Fatalf("expired pin restored: %+v", restarted.pinSpecs)
	}
}

func TestCapacityBaselineReplay(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 99, "capacity-token")
	if err != nil {
		t.Fatal(err)
	}
	rows := 76800
	h := HourStart(time.Now())
	for i := 0; i < rows; i++ {
		row := Row{
			WindowStartUTC: h.Format(time.RFC3339),
			NodeID:         99, UserID: i % 64,
			DestDomain: "capacity.example",
			DestPort:   443, FactSource: "requested_domain",
			Sessions: 1, Established: 1, BytesUp: 100, BytesDown: 200,
			EvidenceQuality: 1, Category: "",
		}
		if err := r.Append(row); err != nil {
			t.Fatal(err)
		}
	}
	b := r.DiskBytes()
	canonical, _ := CanonicalRows([]Row{{NodeID: 99, UserID: 1, DestDomain: "capacity.example", DestPort: 443, FactSource: "requested_domain", Sessions: 1, Established: 1, BytesUp: 100, BytesDown: 200, EvidenceQuality: 1, Category: ""}})
	t.Logf("replay rows=%d disk_bytes=%d canonical_payload_bytes=%d encrypted_frame_baseline=%d", rows, b, len(canonical), b/int64(rows))
	// Assertions (NU-6 M-3565): the replay used to be Logf-only,
	// so a frame-size or accounting regression passed silently.
	// Every appended row has identical shape except the UserID
	// digit count (i%64: 10 one-digit and 54 two-digit ids per
	// 64-row cycle), so the exact expected total is computable
	// from two measured frames.
	frameFor := func(userID int) int64 {
		sample := Row{
			WindowStartUTC: h.Format(time.RFC3339),
			NodeID:         99, UserID: userID,
			DestDomain: "capacity.example",
			DestPort:   443, FactSource: "requested_domain",
			Sessions: 1, Established: 1, BytesUp: 100, BytesDown: 200,
			EvidenceQuality: 1, Category: "",
		}
		encoded, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := Encrypt(r.key, encoded)
		if err != nil {
			t.Fatal(err)
		}
		return int64(len(frame))
	}
	cycles := int64(rows / 64)
	want := cycles * (10*frameFor(5) + 54*frameFor(55))
	if b != want {
		t.Fatalf("replay disk bytes=%d, want exactly %d from measured frames", b, want)
	}
	var dirBytes int64
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().IsRegular() {
			dirBytes += info.Size()
		}
	}
	if dirBytes != b {
		t.Fatalf("ring accounting=%d, directory ground truth=%d", b, dirBytes)
	}
}

func TestBudgetABMeasurement(t *testing.T) {
	heapDelta := func(fn func()) uint64 {
		runtime.GC()
		var before, runtimeAfter runtime.MemStats
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&runtimeAfter)
		if runtimeAfter.HeapAlloc >= before.HeapAlloc {
			return runtimeAfter.HeapAlloc - before.HeapAlloc
		}
		return 0
	}
	disabled := heapDelta(func() { _ = DisabledRing() })
	r, err := NewRing(t.TempDir(), 100, "budget-token")
	if err != nil {
		t.Fatal(err)
	}
	var idleAgg, loadedAgg *Aggregator
	idle := heapDelta(func() { idleAgg = NewAggregator(r, 1, 1) })
	loaded := heapDelta(func() {
		loadedAgg = NewAggregator(r, 1, 1)
		h := HourStart(time.Now())
		for i := 0; i < 1000; i++ {
			loadedAgg.Record(Observation{Window: h, UserID: i % 64, DestDomain: "budget.example", DestPort: 443, FactSource: "requested_domain", BytesUp: 100, BytesDown: 200, Sessions: 1})
		}
	})
	t.Logf("A/B heap delta bytes disabled=%d enabled_idle=%d enabled_loaded=%d", disabled, idle, loaded)
	// Assertions (NU-6 M-3566): the A/B measurement used to be
	// Logf-only. The loaded aggregator must account strictly more
	// than the idle one and must stay inside the memory budget.
	if got := loadedAgg.Stats().MemoryBytes; got > MemoryBudget {
		t.Fatalf("loaded aggregator memory=%d exceeds budget=%d", got, MemoryBudget)
	}
	if loadedAgg.Stats().MemoryBytes <= idleAgg.Stats().MemoryBytes {
		t.Fatalf("loaded aggregator memory=%d should exceed idle=%d",
			loadedAgg.Stats().MemoryBytes, idleAgg.Stats().MemoryBytes)
	}
}
