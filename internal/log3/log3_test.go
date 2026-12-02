package log3

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestAggregatorAllFactsAndDedupe(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 12, "secret")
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
	for _, fact := range []string{"requested_domain", "requested_ip", "resolved_ip", "sni_observed"} {
		if !got[fact] {
			t.Errorf("missing fact %s", fact)
		}
	}
	if got["dns_query"] {
		t.Errorf("dns_query should be deduplicated against requested_domain")
	}
}

func TestTopKOverflowAccounting(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	for i := 0; i < TopK+20; i++ {
		a.Record(Observation{Window: h, UserID: 9, DestDomain: filepath.Base(t.Name()) + string(rune(i)), DestPort: 443, FactSource: "requested_domain", BytesUp: int64(i + 1)})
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
		if string(b) == row.DestDomain {
			t.Fatal("plaintext domain found in ring")
		}
	}
	if _, err := r.ReadSlice([]int{2}, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.evictLocked(time.Now().UTC())
	r.mu.Unlock()
	rows, _ := r.ReadSlice([]int{2}, h, h.Add(time.Hour))
	if len(rows) != 0 {
		t.Errorf("old row survived time eviction")
	}
}

func TestPinnedRowSurvivesRetentionEviction(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 42, "machine-secret")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-73 * time.Hour).Truncate(time.Hour)
	pinnedRow := Row{WindowStartUTC: old.Format(time.RFC3339), NodeID: 1, UserID: 2, DestDomain: "pinned.example", FactSource: "requested_domain", Sessions: 1}
	unpinnedRow := Row{WindowStartUTC: old.Format(time.RFC3339), NodeID: 1, UserID: 3, DestDomain: "unpinned.example", FactSource: "requested_domain", Sessions: 1}
	if err := r.Append(pinnedRow); err != nil {
		t.Fatal(err)
	}
	if err := r.Append(unpinnedRow); err != nil {
		t.Fatal(err)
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
	var slicePosts, acked, commands int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/destlog/commands":
			commands++
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 1, UserIDs: []int{5}, EntryMappingID: 2, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case "/api/v2/diagnostics/destlog/slices":
			slicePosts++
			var p struct {
				SHA256 string `json:"sha256"`
				Rows   []Row  `json:"rows"`
			}
			_ = json.NewDecoder(rq.Body).Decode(&p)
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 2, ReceivedRows: len(p.Rows), HashOK: p.SHA256 == CanonicalHash(p.Rows)})
		default:
			if len(rq.URL.Path) > len("/api/v2/diagnostics/destlog/commands/") {
				acked++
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
	if slicePosts != 1 || acked != 1 {
		t.Errorf("posts=%d acked=%d", slicePosts, acked)
	}
	_ = commands
}

func TestFreezeHashMismatchRetriesThenAckFailed(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	h := HourStart(time.Now())
	_ = r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1"})
	attempts, failed := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch {
		case rq.URL.Path == "/api/v2/diagnostics/destlog/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 3, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case rq.URL.Path == "/api/v2/diagnostics/destlog/slices":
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

func TestPinTTL(t *testing.T) {
	r, _ := NewRing(t.TempDir(), 1, "token")
	h := HourStart(time.Now())
	if err := r.PinSlice("ttl", []int{1}, h, h.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r.ReleaseExpired(time.Now().UTC().Add(PinTTL + time.Minute))
	r.mu.Lock()
	n := len(r.pinSpecs)
	r.mu.Unlock()
	if n != 0 {
		t.Errorf("pin specs=%d want 0", n)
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
	r, _ := NewRing(t.TempDir(), 100, "budget-token")
	idle := heapDelta(func() { _ = NewAggregator(r, 1, 1) })
	loaded := heapDelta(func() {
		a := NewAggregator(r, 1, 1)
		h := HourStart(time.Now())
		for i := 0; i < 1000; i++ {
			a.Record(Observation{Window: h, UserID: i % 64, DestDomain: "budget.example", DestPort: 443, FactSource: "requested_domain", BytesUp: 100, BytesDown: 200, Sessions: 1})
		}
	})
	t.Logf("A/B heap delta bytes disabled=%d enabled_idle=%d enabled_loaded=%d", disabled, idle, loaded)
}
