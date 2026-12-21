package log3

// NU-6 regression tests (2026-12-21): one or more per production
// fix in the NU-6 batch. Cluster ids refer to
// node-track/02-audit-remainder.md §2.2.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// M-3426: concurrent offset merges must not lose each other's
// entries (the merge is a read-modify-write cycle).
func TestBrowseOffsetsConcurrentMergesDoNotLoseEntries(t *testing.T) {
	dir := t.TempDir()
	hour := HourStart(time.Now()).Unix()
	const writers = 16
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			key := fmt.Sprintf("key-%d", w)
			if err := mergeBrowseOffsetsFile(dir, hour, map[string][2]int{key: {w, w + 100}}); err != nil {
				t.Error(err)
			}
		}(w)
	}
	wg.Wait()
	merged := loadBrowseOffsets(dir, hour)
	if len(merged) != writers {
		t.Fatalf("merged sidecar has %d entries, want %d (concurrent merges lost entries)", len(merged), writers)
	}
}

// M-3425: a corrupt sidecar loads as empty (and is logged), never
// as a partial map.
func TestLoadBrowseOffsetsCorruptFileReturnsEmpty(t *testing.T) {
	dir := t.TempDir()
	hour := HourStart(time.Now()).Unix()
	if err := os.WriteFile(browseOffsetsPath(dir, hour), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadBrowseOffsets(dir, hour); len(got) != 0 {
		t.Fatalf("corrupt sidecar loaded %d entries, want 0", len(got))
	}
}

// M-3444: browse state save is atomic (temp + rename) and leaves
// no temp residue.
func TestBrowseStateSaveLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, browseStateFile)
	st := loadBrowseState(path, time.Now())
	recent := fmt.Sprintf("%d", time.Now().Add(-time.Hour).Unix())
	st.Exported[recent] = "fp"
	if err := st.save(path); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("state save left temp file %q", e.Name())
		}
	}
	loaded := loadBrowseState(path, time.Now())
	if loaded.Exported[recent] != "fp" {
		t.Fatalf("state round trip lost the exported entry: %v", loaded.Exported)
	}
}

// M-3441/M-3400: Stop on a never-started exporter returns.
func TestExporterStopWithoutStartReturns(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	e := NewBrowseExporter("http://127.0.0.1:1", "token", 3, 1, r, a, true)
	done := make(chan struct{})
	go func() { e.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop deadlocked on a never-started exporter")
	}
}

// M-3433 (Stop side): Stop on a never-started freeze client
// returns, and Stop after Start waits for the poll goroutine.
func TestFreezeStopWithoutStartReturns(t *testing.T) {
	c := NewFreezeClient("http://127.0.0.1:1", "token", 1, 1, 1, DisabledRing())
	done := make(chan struct{})
	go func() { c.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop deadlocked on a never-started freeze client")
	}
}

// M-3430: SetPollInterval wakes a running client's current wait.
func TestFreezeSetPollIntervalTakesEffectOnRunningClient(t *testing.T) {
	var polls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		polls.Add(1)
		_ = json.NewEncoder(w).Encode(FreezePoll{})
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, DisabledRing())
	c.SetHTTPClient(server.Client())
	c.SetPollInterval(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.Start(ctx)
	defer c.Stop()
	c.SetPollInterval(10 * time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for polls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if polls.Load() == 0 {
		t.Fatal("poll interval change never took effect on the running client")
	}
}

// M-3403/M-3429: a non-2xx reply surfaces the status, not a decode
// error; a 2xx reply with an empty body is a success.
func TestFreezeDoRawStatusBeforeDecode(t *testing.T) {
	h := HourStart(time.Now())
	_ = h
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("not json at all"))
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, DisabledRing())
	c.SetHTTPClient(server.Client())
	err := c.PollOnce(t.Context())
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("poll error = %v, want the http status surfaced", err)
	}
	if strings.Contains(err.Error(), "decode") {
		t.Fatalf("poll error = %v, decode must not mask the status", err)
	}

	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer empty.Close()
	c2 := NewFreezeClient(empty.URL, "token", 1, 1, 1, DisabledRing())
	c2.SetHTTPClient(empty.Client())
	if err := c2.PollOnce(t.Context()); err != nil {
		t.Fatalf("empty 2xx body must be a successful empty poll: %v", err)
	}
}

// M-3405: a fresh-upload ack with hash_ok but slice_id 0 is not a
// success; the command ends in a failed ack after the retries.
func TestFreezeUploadAckWithoutSliceIDFails(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1"}); err != nil {
		t.Fatal(err)
	}
	var slicePosts, failedAcks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch {
		case rq.URL.Path == "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 5, UserIDs: []int{1}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case rq.URL.Path == "/api/v2/diagnostics/dest/slices":
			slicePosts.Add(1)
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 0, HashOK: true})
		default:
			var ack struct {
				Status string `json:"status"`
			}
			_ = json.NewDecoder(rq.Body).Decode(&ack)
			if ack.Status == "failed" {
				failedAcks.Add(1)
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if slicePosts.Load() != 3 {
		t.Fatalf("slice posts=%d, want 3 attempts", slicePosts.Load())
	}
	if failedAcks.Load() != 1 {
		t.Fatalf("failed acks=%d, want 1", failedAcks.Load())
	}
}

// M-3454/M-3478: a folded log whose last append is older than
// Retention becomes evictable under capacity pressure; a fresh one
// stays protected and the append is refused.
func TestEvictionReapsRetentionExpiredFoldedLog(t *testing.T) {
	setup := func(t *testing.T, stale bool) (*Ring, string) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, ".folded-0123456789abcdef.log")
		// Close enough to full that one record append must evict
		// to make room.
		filler := int64(Capacity) - 64
		if err := os.WriteFile(logPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, filler); err != nil {
			t.Fatal(err)
		}
		if stale {
			old := time.Now().Add(-Retention - time.Hour)
			if err := os.Chtimes(logPath, old, old); err != nil {
				t.Fatal(err)
			}
		}
		r, err := NewRing(dir, 1, "token")
		if err != nil {
			t.Fatal(err)
		}
		return r, logPath
	}
	row := Row{WindowStartUTC: HourStart(time.Now()).Format(time.RFC3339), NodeID: 1, UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1"}

	r, logPath := setup(t, true)
	if err := r.Append(row); err != nil {
		t.Fatalf("append behind an expired folded log failed: %v", err)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired folded log was not evicted: stat err=%v", err)
	}

	r2, logPath2 := setup(t, false)
	if err := r2.Append(row); !errors.Is(err, ErrRingFull) {
		t.Fatalf("append behind a fresh folded log error=%v, want ErrRingFull", err)
	}
	if _, err := os.Stat(logPath2); err != nil {
		t.Fatalf("fresh folded log was evicted: %v", err)
	}
}

// M-3451: records removed by capacity pressure (not by age) count
// as dropped.
func TestEvictionCountsCapacityDroppedRecords(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	for _, ip := range []string{"1.1.1.1", "2.2.2.2"} {
		if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 1, FactSource: "requested_ip", DestIP: ip}); err != nil {
			t.Fatal(err)
		}
	}
	// A filler that alone nearly fills the ring, with the newest
	// mtime, so capacity eviction must remove the two records.
	fillerPath := filepath.Join(dir, "filler.bin.tmp")
	if err := os.WriteFile(fillerPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(fillerPath, int64(Capacity)-r.DiskBytes()+2048); err != nil {
		t.Fatal(err)
	}
	if err := r.Evict(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if got := r.Stats().Dropped; got != 2 {
		t.Fatalf("dropped=%d, want 2 capacity-evicted records", got)
	}
	rows, err := r.ReadSlice(nil, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("capacity-evicted rows still readable: %d", len(rows))
	}
	if _, err := os.Stat(fillerPath); err != nil {
		t.Fatalf("recent undecryptable filler must stay protected: %v", err)
	}
}

// M-3502: when consuming a counted folded log fails, the next
// Flush consumes it WITHOUT minting a second overflow row.
func TestConsumeFailureDoesNotDuplicateOverflowCount(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	g := groupKey{Node: 1, User: 1, Hour: h.Format(time.RFC3339), AgentGeneration: 1}
	for _, domain := range []string{"dup-a.example", "dup-b.example"} {
		k := key{Node: 1, User: 1, Hour: h, Domain: domain, Fact: "requested_domain"}
		if _, err := r.appendFoldedHash(g, canonicalHash16(k)); err != nil {
			t.Fatal(err)
		}
	}
	a.mu.Lock()
	a.foldedLogGroups[g] = false
	a.mu.Unlock()
	logPath := filepath.Join(dir, foldedLogName(g))
	r.removeFile = func(path string) error {
		if path == logPath {
			return errors.New("injected remove failure")
		}
		return os.Remove(path)
	}
	if err := a.Flush(); err == nil {
		t.Fatal("first Flush must fail at the consume step")
	}
	r.removeFile = nil
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice(nil, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var overflow []Row
	for _, row := range rows {
		if row.Overflow {
			overflow = append(overflow, row)
		}
	}
	if len(overflow) != 1 || overflow[0].OmittedCount != 2 {
		t.Fatalf("overflow rows after consume retry = %+v, want exactly one with omitted_count 2", overflow)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("folded log not consumed on retry: stat err=%v", err)
	}
}

// M-3525: a failed Flush restores folded keys even when the item
// carried no overflow row.
func TestRequeueRestoresFoldedKeysWithoutOverflowRow(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	g := groupKey{Node: 1, User: 1, Hour: h.Format(time.RFC3339), AgentGeneration: 1}
	k1 := key{Node: 1, User: 1, Hour: h, Domain: "lost-a.example", Fact: "requested_domain"}
	k2 := key{Node: 1, User: 1, Hour: h, Domain: "lost-b.example", Fact: "requested_domain"}
	a.mu.Lock()
	a.foldedKeys[g] = map[key]struct{}{k1: {}, k2: {}}
	a.mu.Unlock()
	r.renameFile = func(string, string) error { return errors.New("injected rename failure") }
	if err := a.Flush(); err == nil {
		t.Fatal("Flush must fail when Append fails")
	}
	r.renameFile = nil
	a.mu.Lock()
	got := len(a.foldedKeys[g])
	a.mu.Unlock()
	if got != 2 {
		t.Fatalf("folded keys after failed flush=%d, want 2 restored", got)
	}
}

// M-3526: a truncation marker re-created by a concurrent Record
// during the append phase survives the in-flight Flush.
func TestTruncatedMarkerRecreatedDuringFlushSurvives(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	g := groupKey{Node: 1, User: 1, Hour: h.Format(time.RFC3339), AgentGeneration: 1}
	a.mu.Lock()
	a.truncatedGroups[g] = a.truncatedEpoch
	a.foldedLogGroups[g] = true
	a.mu.Unlock()
	var once sync.Once
	r.renameFile = func(oldPath, newPath string) error {
		once.Do(func() {
			// Simulate a Record re-marking the group while
			// Flush is in its append phase: the marker gets
			// the CURRENT (advanced) epoch.
			a.mu.Lock()
			a.truncatedGroups[g] = a.truncatedEpoch
			a.mu.Unlock()
		})
		return os.Rename(oldPath, newPath)
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	r.renameFile = nil
	a.mu.Lock()
	_, ok := a.truncatedGroups[g]
	a.mu.Unlock()
	if !ok {
		t.Fatal("truncation marker recreated during Flush was deleted by that Flush")
	}
}

// M-3477: covered in TestPinSliceDoesNotExtendExistingPin.
// M-3481/M-3483: pin argument validation.
func TestPinValidationRejectsBadArgs(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := HourStart(time.Now())
	end := start.Add(time.Hour)
	if err := r.PinSlice("", []int{1}, start, end); err == nil {
		t.Fatal("empty command id accepted")
	}
	if err := r.PinSlice("a|b", []int{1}, start, end); err == nil {
		t.Fatal("command id containing '|' accepted")
	}
	if err := r.PinSlice("ok", []int{1}, end, start); err == nil {
		t.Fatal("end-before-start window accepted")
	}
	if err := r.Pin("ok", "set|x", start, end); err == nil {
		t.Fatal("user set key containing '|' accepted")
	}
}

// M-3488: an expired pin serves no payload and refuses new ones.
func TestPinPayloadExpiredPinRefused(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := HourStart(time.Now())
	end := start.Add(time.Hour)
	if err := r.PinSlice("exp", []int{1}, start, end); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StorePinPayload("exp", start, end, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	key := r.pinKey("exp", start, end)
	r.mu.Lock()
	past := time.Now().UTC().Add(-time.Minute)
	r.pins[key] = past
	r.pinSpecs[key].until = past
	r.mu.Unlock()
	if _, ok := r.PinPayload("exp", start, end); ok {
		t.Fatal("expired pin served its payload")
	}
	if _, err := r.StorePinPayload("exp", start, end, []byte("late")); err == nil {
		t.Fatal("expired pin accepted a payload")
	}
}

// M-3491/M-3458: a pin state that cannot be decrypted is
// quarantined and the ring still starts.
func TestLoadPinsQuarantinesCorruptState(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := HourStart(time.Now())
	if err := r.PinSlice("cmd", []int{1}, start, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pinStateFilename), []byte("garbage-not-a-ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatalf("corrupt pin state bricked NewRing: %v", err)
	}
	if len(restarted.pinSpecs) != 0 {
		t.Fatalf("quarantined state restored pins: %v", restarted.pinSpecs)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), pinStateFilename+".corrupt-") {
			found = true
		}
	}
	if !found {
		t.Fatal("corrupt pin state was not quarantined aside")
	}
}

// M-3460: one invalid persisted pin is skipped; valid pins load.
func TestLoadPinsSkipsInvalidEntryKeepsValid(t *testing.T) {
	dir := t.TempDir()
	key, err := DeriveKey(1, "token")
	if err != nil {
		t.Fatal(err)
	}
	start := HourStart(time.Now())
	end := start.Add(time.Hour)
	validKey := fmt.Sprintf("good|%d|%d", start.Unix(), end.Unix())
	persisted := persistedPins{Pins: []persistedPin{
		{Key: "bad", CommandID: "bad", Start: end, End: start, Until: time.Now().Add(time.Hour)},
		{Key: validKey, CommandID: "good", UserIDs: []int{1}, Start: start, End: end, Until: time.Now().Add(time.Hour), Payload: []byte("kept")},
	}}
	plaintext, err := json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := Encrypt(key, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pinStateFilename), ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	payload, ok := r.PinPayload("good", start, end)
	if !ok || string(payload) != "kept" {
		t.Fatalf("valid pin lost during load: ok=%v payload=%q", ok, payload)
	}
	if len(r.pinSpecs) != 1 {
		t.Fatalf("pin specs=%d, want exactly the valid one", len(r.pinSpecs))
	}
}

// M-3455: empty machine token is refused at key derivation.
func TestDeriveKeyRejectsEmptyToken(t *testing.T) {
	if _, err := DeriveKey(1, ""); err == nil {
		t.Fatal("empty token derived a key")
	}
	if _, err := NewRing(t.TempDir(), 1, ""); err == nil {
		t.Fatal("NewRing accepted an empty token")
	}
}

// M-3519: a symlinked ring directory is refused.
func TestNewRingRejectsSymlinkDir(t *testing.T) {
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRing(link, 1, "token"); err == nil {
		t.Fatal("NewRing accepted a symlinked ring directory")
	}
}

// M-3505/M-3510/M-3512: observation validation at Record.
func TestRecordValidationDropsInvalidObservations(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	h := HourStart(time.Now())
	a.Record(Observation{Window: h, UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.1", Sessions: -1})
	a.Record(Observation{Window: h, UserID: 1, FactSource: "requested_ip", DestIP: "1.1.1.2", DestPort: 70000})
	a.Record(Observation{Window: h, UserID: 1, FactSource: "requested_domain", DestDomain: "", Sessions: 1})
	a.Record(Observation{Window: h, UserID: 1, FactSource: "sni_observed", DestDomain: "", Sessions: 1})
	a.Record(Observation{Window: h, UserID: 1, FactSource: "requested_ip", DestIP: "8.8.8.8", Sessions: 1,
		ResolvedIPs: []string{"999.1.1.1", "1.2.3.4", "1.2.3.4", "", "  "}})
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := r.ReadSlice(nil, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d, want exactly the valid observation + one deduplicated resolved_ip: %+v", len(rows), rows)
	}
	for _, row := range rows {
		if row.FactSource == "resolved_ip" && row.DestIP != "1.2.3.4" {
			t.Fatalf("unexpected resolved row: %+v", row)
		}
	}
}

// M-3536: Append validates the row window and user id.
func TestAppendRejectsMalformedRows(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Append(Row{WindowStartUTC: "not-a-time", UserID: 1, FactSource: "requested_ip"}); err == nil {
		t.Fatal("Append accepted an unparseable window")
	}
	good := HourStart(time.Now()).Format(time.RFC3339)
	if err := r.Append(Row{WindowStartUTC: good, UserID: -1, FactSource: "requested_ip"}); err == nil {
		t.Fatal("Append accepted a negative user id")
	}
}

// M-3463: the extras reader serves partial hashes across small
// buffers instead of returning (0, nil).
func TestFoldedHashSliceReaderPartialBuffers(t *testing.T) {
	hashes := make([][foldedHashSize]byte, 3)
	for i := range hashes {
		for j := range hashes[i] {
			hashes[i][j] = byte(i*foldedHashSize + j)
		}
	}
	reader := extraHashReader(hashes)
	var out []byte
	buf := make([]byte, 5)
	for iter := 0; iter < 100; iter++ {
		n, err := reader.Read(buf)
		out = append(out, buf[:n]...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatal("reader returned (0, nil) with data remaining")
		}
	}
	var want []byte
	for _, h := range hashes {
		want = append(want, h[:]...)
	}
	if string(out) != string(want) {
		t.Fatalf("reader bytes mismatch: got %d bytes, want %d", len(out), len(want))
	}
}

// M-3465: a failed run-file removal keeps the active mark and the
// byte charge.
func TestRemoveCountRunFailureKeepsMarkAndBytes(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".folded-run-test.tmp")
	if err := os.WriteFile(path, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.activeRunFiles[filepath.Base(path)] = struct{}{}
	r.currentBytes += 32
	before := r.currentBytes
	r.mu.Unlock()
	r.removeFile = func(string) error { return errors.New("injected remove failure") }
	r.mu.Lock()
	err = r.removeCountRunLocked(path)
	r.mu.Unlock()
	if err == nil {
		t.Fatal("removeCountRunLocked must surface the remove failure")
	}
	r.mu.Lock()
	_, marked := r.activeRunFiles[filepath.Base(path)]
	bytesAfter := r.currentBytes
	r.mu.Unlock()
	if !marked {
		t.Fatal("active-run mark was dropped despite the failed removal")
	}
	if bytesAfter != before {
		t.Fatalf("byte charge changed after failed removal: %d -> %d", before, bytesAfter)
	}
	r.removeFile = nil
	r.mu.Lock()
	err = r.removeCountRunLocked(path)
	r.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := r.DiskBytes(); got != before-32 {
		t.Fatalf("byte charge after successful removal=%d, want %d", got, before-32)
	}
}

// M-3448: CoverageHours counts real coverage and reports corrupt
// records instead of silently returning a smaller number.
func TestCoverageHoursReportsCorruptRecord(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	h := HourStart(time.Now())
	if err := r.Append(Row{WindowStartUTC: h.Format(time.RFC3339), NodeID: 1, UserID: 1, FactSource: "requested_ip"}); err != nil {
		t.Fatal(err)
	}
	count, err := r.CoverageHours(time.Now().UTC())
	if err != nil || count != 1 {
		t.Fatalf("coverage=%d err=%v, want 1/nil", count, err)
	}
	corrupt := fmt.Sprintf("%020d-%08d-%08d-%08d.bin", h.Unix(), 1, 1, 12345)
	if err := os.WriteFile(filepath.Join(dir, corrupt), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	count, err = r.CoverageHours(time.Now().UTC())
	if err == nil {
		t.Fatal("corrupt record was silently ignored by CoverageHours")
	}
	if count != 1 {
		t.Fatalf("coverage=%d with one corrupt record, want 1", count)
	}
}

// M-3470: a failed partial consume leaves the original log
// byte-identical; a successful one leaves exactly the tail.
func TestConsumeFoldedLogPartialFailureLeavesOriginal(t *testing.T) {
	dir := t.TempDir()
	r, err := NewRing(dir, 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	g := groupKey{Node: 1, User: 1, Hour: HourStart(time.Now()).Format(time.RFC3339), AgentGeneration: 1}
	var hashes [][foldedHashSize]byte
	for i := 0; i < 4; i++ {
		var hash [foldedHashSize]byte
		hash[0] = byte(i + 1)
		hashes = append(hashes, hash)
		if _, err := r.appendFoldedHash(g, hash); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, foldedLogName(g))
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r.renameFile = func(string, string) error { return errors.New("injected rename failure") }
	if err := r.consumeFoldedLog(g, foldedHashSize); err == nil {
		t.Fatal("partial consume must fail when the rename fails")
	}
	r.renameFile = nil
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatal("failed partial consume modified the original log")
	}
	if err := r.consumeFoldedLog(g, foldedHashSize); err != nil {
		t.Fatal(err)
	}
	tail, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	for _, hash := range hashes[1:] {
		want = append(want, hash[:]...)
	}
	if string(tail) != string(want) {
		t.Fatalf("consumed log tail mismatch: got %d bytes, want %d", len(tail), len(want))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".folded-consume-") {
			t.Fatalf("consume left temp file %q", e.Name())
		}
	}
}

// M-3440: a repair for an empty hour INSIDE retention exports an
// empty batch; only an hour older than retention is unavailable.
func TestRepairEmptyHourWithinRetentionExportsEmpty(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	panel := newFakePanel()
	server := httptest.NewServer(http.HandlerFunc(panel.handler))
	defer server.Close()
	e := NewBrowseExporter(server.URL, "token", 3, 1, r, a, true)
	recent := HourStart(time.Now().Add(-2 * time.Hour)).Unix()
	ancient := HourStart(time.Now().Add(-100 * time.Hour)).Unix()
	e.noteAck(browseAck{PendingRepairs: []int64{recent, ancient}})
	if err := e.handleRepairs(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("%d", recent)
	applied, ok := panel.applied[key]
	if !ok {
		t.Fatalf("recent empty hour was not exported as an empty batch; applied=%v unavail=%v", panel.applied, panel.unavail)
	}
	if len(applied) != 0 {
		t.Fatalf("recent empty hour exported %d rows, want 0", len(applied))
	}
	if len(panel.unavail) != 1 || len(panel.unavail[0]) != 1 || panel.unavail[0][0] != ancient {
		t.Fatalf("unavailable reports = %v, want only the ancient hour", panel.unavail)
	}
}

// M-3432: a failing repair keeps the current and remaining hours
// pending instead of dropping them.
func TestHandleRepairsRequeuesOnFailure(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	e := NewBrowseExporter(server.URL, "token", 3, 1, r, a, true)
	h1 := HourStart(time.Now().Add(-3 * time.Hour)).Unix()
	h2 := HourStart(time.Now().Add(-2 * time.Hour)).Unix()
	e.noteAck(browseAck{PendingRepairs: []int64{h1, h2}})
	if err := e.handleRepairs(context.Background()); err == nil {
		t.Fatal("handleRepairs must surface the panel failure")
	}
	e.mu.Lock()
	pending := append([]int64(nil), e.pendingRepairs...)
	e.mu.Unlock()
	if len(pending) != 2 {
		t.Fatalf("pending repairs after failure=%v, want both hours requeued", pending)
	}
}

// M-3445: a 2xx ack with an unparseable body is an error, not an
// empty ack.
func TestBrowsePostAckParseFailureSurfaces(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer server.Close()
	c := NewBrowseClient(server.URL, "token", 3, 1)
	if _, _, err := c.post(context.Background(), browseBatchPayload{HourStartUTC: 1, Rows: []LiteRow{}}); err == nil {
		t.Fatal("unparseable 2xx ack was silently accepted")
	}
}

// M-3439: SetHTTPClient racing post is synchronised.
func TestBrowseClientSetHTTPClientConcurrentPost(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		_ = json.NewEncoder(w).Encode(browseAck{Status: "applied"})
	}))
	defer server.Close()
	c := NewBrowseClient(server.URL, "token", 3, 1)
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.SetHTTPClient(server.Client())
		}()
		go func() {
			defer wg.Done()
			_, _, _ = c.post(context.Background(), browseBatchPayload{HourStartUTC: 1, Rows: []LiteRow{}})
		}()
	}
	wg.Wait()
}
