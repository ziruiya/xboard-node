package log3

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestLiteRowsFromRingMergesPerMapping(t *testing.T) {
	rows := []Row{
		{UserID: 42, DestDomain: "EXAMPLE.com.", DestPort: 443, FactSource: "dns_query", Sessions: 3, FirstOff: 100, LastOff: 200},
		{UserID: 42, DestDomain: "example.com", DestPort: 8443, FactSource: "requested_ip", Sessions: 4, FirstOff: 50, LastOff: 900},
		{UserID: 42, DestIP: "203.0.113.7", DestPort: 8443, FactSource: "requested_ip", Sessions: 2, FirstOff: 10, LastOff: 20},
		{UserID: 42, Overflow: true, Sessions: 9, FirstOff: 1, LastOff: 2},
		{UserID: 42, Sessions: 1, FirstOff: 3, LastOff: 4},
		{UserID: 7, DestDomain: "a.example", FactSource: "dns_query", Sessions: 1, FirstOff: 5, LastOff: 6},
	}
	got := LiteRowsFromRing(rows, true)
	want := []LiteRow{
		{UserID: 7, Dest: "a.example", Kind: 0, First: 5, Last: 6, Hits: 1},
		{UserID: 42, Dest: "203.0.113.7:8443", Kind: 1, First: 10, Last: 20, Hits: 2},
		{UserID: 42, Dest: "example.com", Kind: 0, First: 50, Last: 900, Hits: 7},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("lite rows mismatch:\n got %v\nwant %v", got, want)
	}

	off := LiteRowsFromRing(rows, false)
	for _, r := range off {
		if r.Hits != 1 {
			t.Fatalf("hits-off row has n=%d, want 1: %+v", r.Hits, r)
		}
	}
}

// Shared fixture with the panel test (Log3BrowseLogTest): identical
// row sets must fingerprint identically on both sides of the wire.
func TestBrowseFingerprintSharedFixture(t *testing.T) {
	rows := []LiteRow{
		{UserID: 42, Dest: "a.example", Kind: 0, First: 600, Last: 700, Hits: 2},
		{UserID: 7, Dest: "example.com", Kind: 0, First: 61, Last: 3599, Hits: 12},
		{UserID: 7, Dest: "203.0.113.7:8443", Kind: 1, First: 0, Last: 5, Hits: 1},
	}
	SortLiteRows(rows)
	const want = "ad80ea12b2aa1a2ddafdd454d0f1b9b72dc70aee47a9e20a533fa29e0deb3221"
	if got := BrowseFingerprint(rows); got != want {
		t.Fatalf("fingerprint = %s, want %s", got, want)
	}
	const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := BrowseFingerprint(nil); got != emptySHA {
		t.Fatalf("empty fingerprint = %s, want %s", got, emptySHA)
	}
}

func TestAggregatorFirstLastOffsetsAndSealedWatermark(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	if !a.SealedThrough().IsZero() {
		t.Fatal("watermark must start at zero")
	}
	hour := HourStart(time.Now()).Add(-2 * time.Hour)
	record := func(off int, sessions int64) {
		a.Record(Observation{
			Window: hour.Add(time.Duration(off) * time.Second), UserID: 42,
			FactSource: "requested_ip", DestIP: "203.0.113.7", DestPort: 8443, Sessions: sessions,
		})
	}
	record(300, 1)
	record(60, 2)
	record(1800, 1)
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	if a.SealedThrough().Before(time.Now().Add(-time.Minute)) {
		t.Fatalf("watermark not published after flush: %v", a.SealedThrough())
	}
	rows, err := r.ReadSlice(nil, hour, hour.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("ring rows = %d, want 1", len(rows))
	}
	if rows[0].Sessions != 4 {
		t.Fatalf("sessions = %d, want 4", rows[0].Sessions)
	}
	// Offsets persist in the sidecar (the ring row JSON is frozen),
	// keyed by the row identity, and join back onto ring rows.
	sidecar := loadBrowseOffsets(r.Dir(), hour.Unix())
	entry, ok := sidecar[rowOffsetKey(rows[0])]
	if !ok {
		t.Fatal("sidecar entry missing for the flushed row")
	}
	if entry != [2]int{60, 1800} {
		t.Fatalf("sidecar offsets = %v, want [60 1800]", entry)
	}
	applyBrowseOffsets(r.Dir(), rows)
	if rows[0].FirstOff != 60 || rows[0].LastOff != 1800 {
		t.Fatalf("joined offsets = %d..%d, want 60..1800", rows[0].FirstOff, rows[0].LastOff)
	}
}

// fakePanel is a faithful in-memory implementation of the panel
// staging protocol for exporter tests.
type fakePanel struct {
	mu        sync.Mutex
	staged    map[string]map[int][]LiteRow // hour -> part -> rows
	declared  map[string][2]string         // hour -> (full sha, totals key)
	applied   map[string][]LiteRow
	appliedFP map[string]string
	posts     int
	repairs   []int64 // pending repairs to hand out on the next ack
	unavail   [][]int64
	disputeFP map[string]bool // hours whose applied fingerprint differs
	hits      bool
}

func newFakePanel() *fakePanel {
	return &fakePanel{
		staged: map[string]map[int][]LiteRow{}, declared: map[string][2]string{},
		applied: map[string][]LiteRow{}, appliedFP: map[string]string{},
		disputeFP: map[string]bool{}, hits: true,
	}
}

func (p *fakePanel) handler(w http.ResponseWriter, req *http.Request) {
	// FP-N-14 (R-3): browse batches must go to the renamed neutral path.
	if req.URL.Path != "/api/v2/diagnostics/browse/batches" {
		http.Error(w, "unexpected path "+req.URL.Path, http.StatusNotFound)
		return
	}
	var payload browseBatchPayload
	if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.posts++
	w.Header().Set("Content-Type", "application/json")
	respond := func(status int, ack browseAck) {
		ack.BrowseLogHits = &p.hits
		if len(p.repairs) > 0 {
			ack.PendingRepairs = p.repairs
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(ack)
	}
	if len(payload.RepairUnavailable) > 0 {
		p.unavail = append(p.unavail, payload.RepairUnavailable)
		respond(http.StatusOK, browseAck{Status: "repair_noted"})
		return
	}
	key := strconv.FormatInt(payload.HourStartUTC, 10)
	if fp, ok := p.appliedFP[key]; ok {
		if fp == payload.FullSHA256 {
			respond(http.StatusOK, browseAck{Status: "duplicate"})
		} else {
			respond(http.StatusConflict, browseAck{Status: "dispute"})
		}
		return
	}
	if BrowseFingerprint(payload.Rows) != payload.PartSHA256 {
		respond(http.StatusUnprocessableEntity, browseAck{Status: "rejected", Reason: "part_sha_mismatch"})
		return
	}
	totals := fmt.Sprintf("%d/%d", payload.TotalParts, payload.TotalRows)
	if decl, ok := p.declared[key]; ok && (decl[0] != payload.FullSHA256 || decl[1] != totals) {
		respond(http.StatusUnprocessableEntity, browseAck{Status: "rejected", Reason: "totals_mismatch"})
		return
	}
	p.declared[key] = [2]string{payload.FullSHA256, totals}
	if p.staged[key] == nil {
		p.staged[key] = map[int][]LiteRow{}
	}
	p.staged[key][payload.PartNo] = payload.Rows
	if len(p.staged[key]) < payload.TotalParts {
		respond(http.StatusOK, browseAck{Status: "staged"})
		return
	}
	var all []LiteRow
	for part := 1; part <= payload.TotalParts; part++ {
		all = append(all, p.staged[key][part]...)
	}
	delete(p.staged, key)
	delete(p.declared, key)
	if len(all) != payload.TotalRows || BrowseFingerprint(all) != payload.FullSHA256 {
		respond(http.StatusUnprocessableEntity, browseAck{Status: "rejected", Reason: "assembled_fingerprint_mismatch"})
		return
	}
	p.applied[key] = all
	p.appliedFP[key] = payload.FullSHA256
	respond(http.StatusOK, browseAck{Status: "applied"})
}

func seedSealedHour(t *testing.T) (*Ring, *Aggregator, time.Time) {
	t.Helper()
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	hour := HourStart(time.Now()).Add(-2 * time.Hour)
	a.Record(Observation{Window: hour.Add(61 * time.Second), UserID: 7, FactSource: "dns_query", DestDomain: "Example.COM.", Sessions: 12})
	a.Record(Observation{Window: hour.Add(3599 * time.Second), UserID: 7, FactSource: "dns_query", DestDomain: "example.com", Sessions: 0})
	// A second observation folds into the same row via another source.
	a.Record(Observation{Window: hour.Add(120 * time.Second), UserID: 7, FactSource: "requested_ip", DestDomain: "example.com", DestPort: 443, Sessions: 0})
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	return r, a, hour
}

func TestExporterEndToEndAppliedAndDuplicateSuppressed(t *testing.T) {
	r, a, hour := seedSealedHour(t)
	panel := newFakePanel()
	server := httptest.NewServer(http.HandlerFunc(panel.handler))
	defer server.Close()

	e := NewBrowseExporter(server.URL, "token", 3, 1, r, a, true)
	e.state.StartedAt = hour.Unix() // bound the empty-hour sweep to the seeded hour
	ctx := context.Background()
	if err := e.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	key := strconv.FormatInt(hour.Unix(), 10)
	applied := panel.applied[key]
	if len(applied) != 1 || applied[0].Dest != "example.com" || applied[0].Hits != 12 {
		t.Fatalf("panel applied = %+v, want one example.com row with 12 hits", applied)
	}
	if applied[0].First != 61 || applied[0].Last != 3599 {
		t.Fatalf("applied offsets = %d..%d, want 61..3599", applied[0].First, applied[0].Last)
	}
	postsAfterFirst := panel.posts
	if err := e.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if panel.posts != postsAfterFirst {
		t.Fatalf("second RunOnce posted %d more batches, want 0", panel.posts-postsAfterFirst)
	}
}

func TestExporterRepairRebuildsAndUnrepairableReports(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	hour := HourStart(time.Now()).Add(-3 * time.Hour)
	a.Record(Observation{Window: hour.Add(61 * time.Second), UserID: 7, FactSource: "dns_query", DestDomain: "example.com", Sessions: 12})
	a.Record(Observation{Window: hour.Add(3599 * time.Second), UserID: 7, FactSource: "dns_query", DestDomain: "example.com", Sessions: 0})
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	panel := newFakePanel()
	server := httptest.NewServer(http.HandlerFunc(panel.handler))
	defer server.Close()

	e := NewBrowseExporter(server.URL, "token", 3, 1, r, a, true)
	// Bound the empty-hour sweep to now so the first round exports
	// exactly the seeded hour; a later hour then provides the ack
	// that surfaces the repair request.
	e.state.StartedAt = time.Now().Unix()
	ctx := context.Background()
	if err := e.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	key := strconv.FormatInt(hour.Unix(), 10)
	original := panel.applied[key]
	if len(original) != 1 {
		t.Fatalf("first export applied = %+v, want the seeded hour", original)
	}

	// The panel wipes the hour and asks for a re-export. The repair
	// request is surfaced through an ack directly (the same pattern
	// used for the unrepairable hour below): recording a fresh
	// observation into an already-sealed hour is no longer possible
	// since Record enforces the sealedThrough watermark
	// (F-N-17-44), so a late hour cannot be used as the ack carrier.
	delete(panel.applied, key)
	delete(panel.appliedFP, key)
	e.noteAck(browseAck{PendingRepairs: []int64{hour.Unix()}})
	if err := e.handleRepairs(ctx); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(panel.applied[key]) != fmt.Sprint(original) {
		t.Fatalf("repaired hour = %+v, want %+v", panel.applied[key], original)
	}

	// Repair for an hour the ring no longer holds is reported back
	// as unrepairable instead of being retried forever.
	gone := HourStart(time.Now()).Add(-100 * time.Hour).Unix()
	panel.repairs = []int64{gone}
	e.noteAck(browseAck{PendingRepairs: []int64{gone}})
	if err := e.handleRepairs(ctx); err != nil {
		t.Fatal(err)
	}
	if len(panel.unavail) != 1 || len(panel.unavail[0]) != 1 || panel.unavail[0][0] != gone {
		t.Fatalf("unavailable reports = %v, want [[%d]]", panel.unavail, gone)
	}
}

func TestExporterDisputeBlocksUntilRepair(t *testing.T) {
	r, a, hour := seedSealedHour(t)
	panel := newFakePanel()
	server := httptest.NewServer(http.HandlerFunc(panel.handler))
	defer server.Close()
	// The panel already holds a different fingerprint for the hour.
	key := strconv.FormatInt(hour.Unix(), 10)
	panel.appliedFP[key] = BrowseFingerprint([]LiteRow{{UserID: 1, Dest: "other.example", Hits: 1}})
	panel.applied[key] = []LiteRow{{UserID: 1, Dest: "other.example", Hits: 1}}

	e := NewBrowseExporter(server.URL, "token", 3, 1, r, a, true)
	e.state.StartedAt = hour.Unix()
	ctx := context.Background()
	if err := e.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, blocked := e.state.Disputed[key]; !blocked {
		t.Fatal("hour must be marked disputed")
	}
	posts := panel.posts
	if err := e.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if panel.posts != posts {
		t.Fatal("disputed hour must not be re-posted without a repair request")
	}
	// A repair request unblocks it and the re-export lands.
	delete(panel.applied, key)
	delete(panel.appliedFP, key)
	e.noteAck(browseAck{PendingRepairs: []int64{hour.Unix()}})
	if err := e.handleRepairs(ctx); err != nil {
		t.Fatal(err)
	}
	if len(panel.applied[key]) != 1 || panel.applied[key][0].Dest != "example.com" {
		t.Fatalf("after repair applied = %+v", panel.applied[key])
	}
	if _, blocked := e.state.Disputed[key]; blocked {
		t.Fatal("dispute mark must clear after a successful repair export")
	}
}

func TestBrowseStateRoundTripAndPrune(t *testing.T) {
	path := t.TempDir() + "/state.json"
	st := loadBrowseState(path, time.Now())
	st.Exported["1000"] = "fp-old"
	recent := time.Now().Add(-time.Hour).Unix()
	st.Exported[strconv.FormatInt(recent, 10)] = "fp-new"
	hits := false
	st.PanelHits = &hits
	if err := st.save(path); err != nil {
		t.Fatal(err)
	}
	loaded := loadBrowseState(path, time.Now())
	if _, ok := loaded.Exported["1000"]; ok {
		t.Fatal("stale entry must be pruned on save")
	}
	if loaded.Exported[strconv.FormatInt(recent, 10)] != "fp-new" {
		t.Fatal("recent entry lost")
	}
	if loaded.PanelHits == nil || *loaded.PanelHits {
		t.Fatal("panel hits mode lost")
	}
	keys := make([]string, 0, len(loaded.Exported))
	for k := range loaded.Exported {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	_ = keys
}
