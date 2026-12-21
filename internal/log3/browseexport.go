package log3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

// BrowseLog hourly exporter (design SS5): folds one sealed hour of
// ring rows into lite rows (SS9 mapping), fingerprints the set, and
// pushes it to the panel in parts under the staging protocol. The
// panel is the system of record; this side keeps only enough state
// to avoid re-sending applied hours and to honour repair requests.

const (
	browsePartMaxRows     = 20000
	browseStateFile       = ".state.json"
	legacyBrowseStateFile = ".browse-state.json"
	browseStateVersion    = 1
)

// LiteRow is the wire and fingerprint unit of BrowseLog.
type LiteRow struct {
	UserID int    `json:"u"`
	Dest   string `json:"d"`
	Kind   int    `json:"k"` // 0 = domain, 1 = ip literal
	First  int    `json:"f"` // seconds from hour start
	Last   int    `json:"l"`
	Hits   int64  `json:"n"`
}

// LiteRowsFromRing merges ring rows into lite rows per the SS9
// mapping: domains are lowercased and stripped of a trailing dot and
// merge across ports, sources and entry mappings; rows without a
// domain fall back to ip:port; overflow rows and rows with no
// observable destination are dropped. With hits off every count is
// normalised to 1 (presence only), mirroring the panel.
func LiteRowsFromRing(rows []Row, hitsEnabled bool) []LiteRow {
	type liteKey struct {
		user int
		dest string
		kind int
	}
	merged := make(map[liteKey]*LiteRow)
	for _, row := range rows {
		if row.Overflow {
			continue
		}
		dest := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(row.DestDomain)), ".")
		kind := 0
		if dest == "" {
			ip := strings.TrimSpace(row.DestIP)
			if ip == "" {
				continue
			}
			dest = ip
			if row.DestPort > 0 {
				// JoinHostPort brackets IPv6 literals; a bare
				// "ip:port" concatenation is ambiguous for them
				// (NU-6 M-3442).
				dest = net.JoinHostPort(ip, strconv.Itoa(row.DestPort))
			}
			kind = 1
		}
		k := liteKey{user: row.UserID, dest: dest, kind: kind}
		lite := merged[k]
		if lite == nil {
			lite = &LiteRow{UserID: row.UserID, Dest: dest, Kind: kind, First: row.FirstOff, Last: row.LastOff}
			merged[k] = lite
		} else {
			if row.FirstOff < lite.First {
				lite.First = row.FirstOff
			}
			if row.LastOff > lite.Last {
				lite.Last = row.LastOff
			}
		}
		lite.Hits += row.Sessions
	}
	out := make([]LiteRow, 0, len(merged))
	for _, lite := range merged {
		if !hitsEnabled {
			lite.Hits = 1
		}
		out = append(out, *lite)
	}
	SortLiteRows(out)
	return out
}

// SortLiteRows orders rows by (user, dest bytes, kind) -- the
// canonical order shared with the panel (BrowseHash).
func SortLiteRows(rows []LiteRow) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].UserID != rows[j].UserID {
			return rows[i].UserID < rows[j].UserID
		}
		if rows[i].Dest != rows[j].Dest {
			return rows[i].Dest < rows[j].Dest
		}
		return rows[i].Kind < rows[j].Kind
	})
}

// BrowseFingerprint hashes a sorted lite row set exactly like the
// panel: one "u|d|k|f|l|n" line per row joined by "\n" (no trailing
// newline), sha256 hex. The empty set hashes the empty string.
func BrowseFingerprint(rows []LiteRow) string {
	var b strings.Builder
	for i, r := range rows {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d|%s|%d|%d|%d|%d", r.UserID, r.Dest, r.Kind, r.First, r.Last, r.Hits)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// browseState is the exporter's durable memory, stored next to the
// ring and replaced atomically.
type browseState struct {
	Version   int               `json:"version"`
	StartedAt int64             `json:"started_at"` // first run, unix seconds
	PanelHits *bool             `json:"panel_hits,omitempty"`
	Exported  map[string]string `json:"exported"` // hour unix -> fingerprint
	Disputed  map[string]string `json:"disputed"` // hour unix -> fingerprint
}

func loadBrowseState(path string, now time.Time) *browseState {
	if filepath.Base(path) == browseStateFile {
		migrateLegacyStateFile(filepath.Dir(path), browseStateFile, legacyBrowseStateFile)
	}
	st := &browseState{Version: browseStateVersion, StartedAt: now.Unix(), Exported: map[string]string{}, Disputed: map[string]string{}}
	data, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	var loaded browseState
	if err := json.Unmarshal(data, &loaded); err != nil || loaded.Version != browseStateVersion {
		// A corrupt or foreign-version state file silently reset
		// StartedAt and every exported-hour record (NU-6 M-3443);
		// the reset still happens (there is no safe way to trust
		// the contents) but it must be visible in the node log.
		nlog.Core().Warn("browse exporter state is unreadable; starting from a fresh state",
			"path", path)
		return st
	}
	if loaded.Exported == nil {
		loaded.Exported = map[string]string{}
	}
	if loaded.Disputed == nil {
		loaded.Disputed = map[string]string{}
	}
	if loaded.StartedAt == 0 {
		loaded.StartedAt = now.Unix()
	}
	return &loaded
}

func (st *browseState) save(path string) error {
	st.prune(time.Now())
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	// Unique temp name, file sync before rename and directory sync
	// after it (NU-6 M-3444): the previous fixed "<path>.tmp" +
	// WriteFile + bare Rename could lose the newest state in a
	// crash and let two writers share one temp file.
	dir := filepath.Dir(path)
	tmpFile, err := os.CreateTemp(dir, ".browse-state-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDirPath(dir)
}

// prune drops bookkeeping older than the ring retention window.
func (st *browseState) prune(now time.Time) {
	cutoff := now.Add(-Retention - time.Hour).Unix()
	for key := range st.Exported {
		if h, err := strconv.ParseInt(key, 10, 64); err == nil && h < cutoff {
			delete(st.Exported, key)
		}
	}
	for key := range st.Disputed {
		if h, err := strconv.ParseInt(key, 10, 64); err == nil && h < cutoff {
			delete(st.Disputed, key)
		}
	}
}

type browseAck struct {
	Status         string  `json:"status"`
	Reason         string  `json:"reason"`
	BrowseLogHits  *bool   `json:"browse_log_hits"`
	PendingRepairs []int64 `json:"pending_repairs"`
}

type browseBatchPayload struct {
	MachineID         int       `json:"machine_id"`
	Token             string    `json:"token"`
	NodeID            int       `json:"node_id"`
	HourStartUTC      int64     `json:"hour_start_utc,omitempty"`
	PartNo            int       `json:"part_no,omitempty"`
	TotalParts        int       `json:"total_parts,omitempty"`
	TotalRows         int       `json:"total_rows"`
	FullSHA256        string    `json:"full_sha256,omitempty"`
	PartSHA256        string    `json:"part_sha256,omitempty"`
	Rows              []LiteRow `json:"rows"`
	RepairUnavailable []int64   `json:"repair_unavailable,omitempty"`
}

// BrowseClient posts browse batches with the machine credentials in
// the body, the same auth shape as the destlog slices.
type BrowseClient struct {
	baseURL    string
	token      string
	machineID  int
	nodeID     int
	mu         sync.Mutex
	httpClient *http.Client
}

func NewBrowseClient(baseURL, token string, machineID, nodeID int) *BrowseClient {
	return &BrowseClient{
		baseURL: stringsTrim(baseURL), token: token, machineID: machineID, nodeID: nodeID,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// SetHTTPClient swaps the HTTP client; it is synchronised with the
// read in post (NU-6 M-3439), which previously raced with it.
func (c *BrowseClient) SetHTTPClient(h *http.Client) {
	c.mu.Lock()
	c.httpClient = h
	c.mu.Unlock()
}

func (c *BrowseClient) post(ctx context.Context, payload browseBatchPayload) (browseAck, int, error) {
	var ack browseAck
	payload.MachineID = c.machineID
	payload.Token = c.token
	payload.NodeID = c.nodeID
	body, err := json.Marshal(payload)
	if err != nil {
		return ack, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/v2/diagnostics/browse/batches", bytes.NewReader(body))
	if err != nil {
		return ack, 0, err
	}
	httpua.Apply(req)
	req.Header.Set("Content-Type", "application/json")
	c.mu.Lock()
	httpClient := c.httpClient
	c.mu.Unlock()
	resp, err := httpClient.Do(req)
	if err != nil {
		return ack, 0, err
	}
	defer resp.Body.Close()
	// Read and parse failures are surfaced (NU-6 M-3445): a 2xx ack
	// whose body cannot be read or parsed is not evidence the panel
	// applied anything, and silently treating it as an empty ack
	// hid ingest problems. Non-2xx handling keeps the status-driven
	// behaviour below, including the dispute carve-out.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ack, resp.StatusCode, fmt.Errorf("read access log ingest response: %w", err)
	}
	if len(data) > 0 {
		if uerr := json.Unmarshal(data, &ack); uerr != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return ack, resp.StatusCode, fmt.Errorf("parse access log ingest ack: %w", uerr)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if ack.Status == "dispute" {
			return ack, resp.StatusCode, nil
		}
		return ack, resp.StatusCode, fmt.Errorf("access log ingest http %d: %s", resp.StatusCode, ack.Reason)
	}
	return ack, resp.StatusCode, nil
}

// BrowseExporter drives the hourly export loop.
type BrowseExporter struct {
	client      *BrowseClient
	ring        *Ring
	agg         *Aggregator
	statePath   string
	hitsDefault bool

	mu             sync.Mutex
	state          *browseState
	pendingRepairs []int64
	pollEvery      time.Duration
	closed         chan struct{}
	closeOnce      sync.Once
	done           chan struct{}
	started        atomic.Bool
}

func NewBrowseExporter(baseURL, token string, machineID, nodeID int, ring *Ring, agg *Aggregator, hitsDefault bool) *BrowseExporter {
	migrateLegacyStateFile(ring.Dir(), browseStateFile, legacyBrowseStateFile)
	statePath := filepath.Join(ring.Dir(), browseStateFile)
	return &BrowseExporter{
		client: NewBrowseClient(baseURL, token, machineID, nodeID),
		ring:   ring, agg: agg, statePath: statePath, hitsDefault: hitsDefault,
		state: loadBrowseState(statePath, time.Now()),
		// 5-minute tick per design SS5.1. Lag budget (SS10.3, <= ~75
		// min worst case): 60 min hour + <=5 min seal lag (the 5-min
		// Aggregator Flush ticker in service.go) + 5 min tick + push
		// seconds ~= 70 min. A 10-minute tick pushed the total to
		// ~76 min, past the budget (review F-6, 2026-12-11).
		pollEvery: 5 * time.Minute,
		closed:    make(chan struct{}),
		done:      make(chan struct{}),
	}
}

// SetPollInterval changes the export tick; it is synchronised with
// the read in the Start loop (NU-6 M-3431/M-3398), which previously
// raced with this write.
func (e *BrowseExporter) SetPollInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	e.mu.Lock()
	e.pollEvery = d
	e.mu.Unlock()
}

func (e *BrowseExporter) PollInterval() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pollEvery <= 0 {
		return 5 * time.Minute
	}
	return e.pollEvery
}

func (e *BrowseExporter) Start(ctx context.Context) {
	e.started.Store(true)
	go func() {
		defer close(e.done)
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-e.closed:
				return
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			if err := e.RunOnce(ctx); err != nil {
				nlog.Core().Warn("access log export round failed", "error", err.Error())
			}
			timer.Reset(e.PollInterval())
		}
	}()
}

// Stop signals the export loop to exit and waits for it — but only
// when Start actually ran: waiting on done unconditionally deadlocked
// callers that stop an exporter they never started (NU-6
// M-3441/M-3400).
func (e *BrowseExporter) Stop() {
	e.closeOnce.Do(func() { close(e.closed) })
	if e.started.Load() {
		<-e.done
	}
}

func (e *BrowseExporter) hitsEnabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.PanelHits != nil {
		return *e.state.PanelHits
	}
	return e.hitsDefault
}

func (e *BrowseExporter) noteAck(ack browseAck) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ack.BrowseLogHits != nil {
		if e.state.PanelHits == nil || *e.state.PanelHits != *ack.BrowseLogHits {
			e.state.PanelHits = ack.BrowseLogHits
			if err := e.state.save(e.statePath); err != nil {
				// The hits-mode flip is panel-driven state;
				// losing it silently (NU-6 M-3402) made the
				// next round disagree with the panel about
				// fingerprint inputs.
				nlog.Core().Warn("browse exporter state save failed",
					"path", e.statePath, "error", err.Error())
			}
		}
	}
	for _, hour := range ack.PendingRepairs {
		found := false
		for _, existing := range e.pendingRepairs {
			if existing == hour {
				found = true
				break
			}
		}
		if !found {
			e.pendingRepairs = append(e.pendingRepairs, hour)
		}
	}
}

// candidateHours lists the sealed hours in the ring window that are
// not yet applied or disputed, oldest first. Hours with ring rows
// are always candidates; hours without rows are candidates only from
// the exporter's first-run hour on (an empty batch still proves the
// hour was observed and empty, which the SS7.1 grid relies on).
func (e *BrowseExporter) candidateHours() ([]int64, map[int64][]Row, error) {
	sealed := e.agg.SealedThrough()
	if sealed.IsZero() {
		return nil, nil, nil
	}
	windowStart := HourStart(sealed.Add(-Retention))
	rows, err := e.ring.ReadSlice(nil, windowStart, sealed)
	if err != nil {
		return nil, nil, err
	}
	applyBrowseOffsets(e.ring.Dir(), rows)
	byHour := make(map[int64][]Row)
	for _, row := range rows {
		hourTime, perr := time.Parse(time.RFC3339, row.WindowStartUTC)
		if perr != nil {
			continue
		}
		hour := hourTime.Unix()
		if hour+3600 <= sealed.Unix() {
			byHour[hour] = append(byHour[hour], row)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	candidates := make(map[int64]bool)
	for hour := range byHour {
		candidates[hour] = true
	}
	firstHour := HourStart(time.Unix(e.state.StartedAt, 0).UTC()).Unix()
	// Termination bound for the empty-hour sweep (F-N-16-3): hours
	// older than the prune cutoff can never be marked exported —
	// save() prunes their Exported records on every cycle — so
	// sweeping from StartedAt re-pushed them as empty batches
	// forever and the work grew with uptime. The ring cannot hold
	// data that old either, so start the sweep at the oldest hour
	// whose export record would survive pruning.
	pruneCutoff := time.Now().Add(-Retention - time.Hour).Unix()
	if earliest := (pruneCutoff + 3599) / 3600 * 3600; firstHour < earliest {
		firstHour = earliest
	}
	for hour := firstHour; hour+3600 <= sealed.Unix(); hour += 3600 {
		candidates[hour] = true
	}
	hours := make([]int64, 0, len(candidates))
	for hour := range candidates {
		key := strconv.FormatInt(hour, 10)
		if _, done := e.state.Exported[key]; done {
			continue
		}
		if _, blocked := e.state.Disputed[key]; blocked {
			continue
		}
		hours = append(hours, hour)
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })
	return hours, byHour, nil
}

// RunOnce exports every pending sealed hour, handling repair
// requests surfaced by acks as soon as they appear.
func (e *BrowseExporter) RunOnce(ctx context.Context) error {
	pruneBrowseOffsets(e.ring.Dir(), time.Now())
	hours, byHour, err := e.candidateHours()
	if err != nil {
		return err
	}
	for _, hour := range hours {
		if err := e.exportHour(ctx, hour, byHour[hour], false); err != nil {
			return err
		}
		if e.hasPendingRepairs() {
			if err := e.handleRepairs(ctx); err != nil {
				return err
			}
		}
	}
	if e.hasPendingRepairs() {
		if err := e.handleRepairs(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (e *BrowseExporter) hasPendingRepairs() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.pendingRepairs) > 0
}

// exportHour pushes one hour in parts. With force set it ignores the
// exported/disputed marks (repair re-export).
func (e *BrowseExporter) exportHour(ctx context.Context, hour int64, ringRows []Row, force bool) error {
	lite := LiteRowsFromRing(ringRows, e.hitsEnabled())
	fingerprint := BrowseFingerprint(lite)
	key := strconv.FormatInt(hour, 10)

	e.mu.Lock()
	if !force {
		if e.state.Exported[key] == fingerprint {
			e.mu.Unlock()
			return nil
		}
		if _, blocked := e.state.Disputed[key]; blocked {
			e.mu.Unlock()
			return nil
		}
	}
	e.mu.Unlock()

	totalParts := (len(lite) + browsePartMaxRows - 1) / browsePartMaxRows
	if totalParts == 0 {
		totalParts = 1
	}
	for part := 1; part <= totalParts; part++ {
		start := (part - 1) * browsePartMaxRows
		end := start + browsePartMaxRows
		if end > len(lite) {
			end = len(lite)
		}
		slice := lite[start:end]
		if slice == nil {
			slice = []LiteRow{}
		}
		ack, _, err := e.client.post(ctx, browseBatchPayload{
			HourStartUTC: hour, PartNo: part, TotalParts: totalParts,
			TotalRows: len(lite), FullSHA256: fingerprint,
			PartSHA256: BrowseFingerprint(slice), Rows: slice,
		})
		e.noteAck(ack)
		if err != nil {
			return err
		}
		switch ack.Status {
		case "staged":
			continue
		case "applied", "duplicate":
			e.mu.Lock()
			e.state.Exported[key] = fingerprint
			delete(e.state.Disputed, key)
			err := e.state.save(e.statePath)
			e.mu.Unlock()
			return err
		case "dispute":
			e.mu.Lock()
			e.state.Disputed[key] = fingerprint
			err := e.state.save(e.statePath)
			e.mu.Unlock()
			return err
		default:
			return fmt.Errorf("access log ingest unexpected ack %q for hour %d", ack.Status, hour)
		}
	}
	return nil
}

// handleRepairs re-exports the hours the panel asked for, rebuilt
// from whatever the ring still holds; hours the ring no longer has
// are reported back as unrepairable so the panel can clear them.
//
// Repairs are processed one hour at a time: the previous shape
// detached the whole pending list up front, so one failing repair
// silently dropped every unprocessed request (NU-6 M-3432), and it
// discarded the mark-clearing save error (NU-6 M-3404). A failure
// now requeues the current and all remaining hours and reports the
// error.
func (e *BrowseExporter) handleRepairs(ctx context.Context) error {
	e.mu.Lock()
	hours := e.pendingRepairs
	e.pendingRepairs = nil
	e.mu.Unlock()
	if len(hours) == 0 {
		return nil
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })

	requeue := func(from int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, hour := range hours[from:] {
			found := false
			for _, existing := range e.pendingRepairs {
				if existing == hour {
					found = true
					break
				}
			}
			if !found {
				e.pendingRepairs = append(e.pendingRepairs, hour)
			}
		}
	}

	var unavailable []int64
	for i, hour := range hours {
		// A repair supersedes the local marks for the hour.
		e.mu.Lock()
		key := strconv.FormatInt(hour, 10)
		delete(e.state.Exported, key)
		delete(e.state.Disputed, key)
		saveErr := e.state.save(e.statePath)
		e.mu.Unlock()
		if saveErr != nil {
			requeue(i)
			return saveErr
		}
		start := time.Unix(hour, 0).UTC()
		rows, err := e.ring.ReadSlice(nil, start, start.Add(time.Hour))
		if err != nil {
			requeue(i)
			return err
		}
		applyBrowseOffsets(e.ring.Dir(), rows)
		if len(rows) == 0 {
			// An empty hour inside the retention window is a
			// genuinely empty hour, not a lost one: export the
			// empty batch so the panel can close the repair
			// instead of reporting it unavailable (NU-6
			// M-3440). Only hours older than retention are
			// unrepairable.
			if hour >= HourStart(time.Now().Add(-Retention)).Unix() {
				if err := e.exportHour(ctx, hour, rows, true); err != nil {
					requeue(i)
					return err
				}
			} else {
				unavailable = append(unavailable, hour)
			}
			continue
		}
		if err := e.exportHour(ctx, hour, rows, true); err != nil {
			requeue(i)
			return err
		}
	}
	if len(unavailable) > 0 {
		ack, _, err := e.client.post(ctx, browseBatchPayload{RepairUnavailable: unavailable})
		e.noteAck(ack)
		if err != nil {
			return err
		}
	}
	return nil
}
