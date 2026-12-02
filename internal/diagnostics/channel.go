package diagnostics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	ingestPath  = "/api/v2/diagnostics/log1/ingest"
	maxBody     = 4 << 20
	maxCounter  = (1 << 53) - 1
	retryDelay  = 30 * time.Second
	tickPeriod  = 200 * time.Millisecond
	reportTTL   = 7 * 24 * time.Hour
	nodeStaleIn = 15 * time.Minute

	// LOG1-M-06 capacity model. A machine produces one report per node
	// per window, all sealed at the same window boundary, so admission
	// capacity must absorb a full window burst plus the previous
	// window's undelivered residue. The soft limit tracks the number of
	// distinct reporting nodes actually observed (4x headroom plus a
	// fixed margin), never a fleet-specific node count. Hard caps bound
	// memory regardless of producer behaviour.
	minQueueReports = 128
	maxQueueReports = 4096
	maxQueueBytes   = 32 << 20
	nodeHeadroom    = 4
	nodeMargin      = 32
	// maxTrackedNodes hard-bounds the node-statistics map: entries are
	// pruned after nodeStaleIn, and if a burst of distinct node IDs
	// still exceeds this cap the least recently seen are dropped.
	maxTrackedNodes = 8192
)

// queuedReport is one undelivered window report plus its estimated
// encoded size, used for the queue byte bound.
type queuedReport struct {
	report      Report
	forensic    *ForensicReport
	size        int
	budgetBytes int
}

func (c *Channel) dropForensic() {
	for {
		previous := c.forensicDrops.Load()
		if previous == maxCounter || c.forensicDrops.CompareAndSwap(previous, previous+1) {
			c.persistenceMu.Lock()
			if c.forensicPersistSignal != nil {
				c.forensicSeq++
				request := forensicPersistRequest{
					seq: c.forensicSeq, value: previous + 1,
				}
				select {
				case c.forensicPersistSignal <- request:
				default:
				}
			}
			c.persistenceMu.Unlock()
			return
		}
	}
}

// reportQueue is the bounded FIFO buffer between the per-node
// collectors and the channel sender. When admission would exceed the
// capacity model, queued reports are evicted and counted as dropped
// under the fair eviction order documented on push: under sustained
// overload the loss is shared across nodes and rotates across windows
// instead of starving a fixed tail of nodes on every window
// (LOG1-M-06 fairness requirement).
type reportQueue struct {
	mu                           sync.Mutex
	items                        []queuedReport
	forensicItemsCharge          int
	forensicItemsTemporaryCharge int
	bytes                        int
	nodes                        *intOpenTable[time.Time]
	maxReports                   int
	maxBytes                     int
	// Fairness state for the singleton fallback in evictionIndex:
	// order holds node IDs in first-appearance order (pos indexes
	// it), and rot is the retention-priority rotation, advanced by
	// exactly one per new window (detected via the report window
	// start), so the set of nodes whose single queued report is
	// sacrificed rotates by stable node identity across windows
	// instead of following slice positions.
	order                 []int
	pos                   *intOpenTable[int]
	rot                   int
	lastStart             time.Time
	hasStart              bool
	forensicNodeCounts    *intOpenTable[int]
	forensicNodeMapCharge int
}

func (c *Channel) persistForensic() error {
	total := c.forensicDrops.Load()
	c.persistenceMu.Lock()
	c.forensicSeq++
	seq := c.forensicSeq
	historical := c.historicalUnverified
	c.persistenceMu.Unlock()
	if c.forensicPersistFn != nil {
		err := c.forensicPersistFn()
		if err != nil {
			c.forensicPersistenceDegraded.Store(true)
			return err
		}
		c.persistenceMu.Lock()
		c.forensicPersisted = total
		c.publishedTotal = total
		c.persistenceMu.Unlock()
		return nil
	}
	if total == c.forensicPersisted && c.historicalUnverified == historical {
		return nil
	}
	state := forensicStateFile{
		Value: total, Seq: seq, CleanShutdown: false,
		CounterBaseUnverified: c.historicalUnverified,
	}
	if err := c.writeForensicState(state); err != nil {
		c.forensicPersistenceDegraded.Store(true)
		return err
	}
	c.persistenceMu.Lock()
	c.forensicPersisted = total
	c.publishedTotal = total
	c.persistenceMu.Unlock()
	return nil
}

func (c *Channel) writeForensicState(state forensicStateFile) error {
	dir := filepath.Dir(c.forensicState)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".diag-forensic-drops-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	payload, err := json.Marshal(state)
	if err == nil {
		_, err = file.Write(payload)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(file.Name(), c.forensicState); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func newReportQueue() *reportQueue {
	q := &reportQueue{
		maxReports:         maxQueueReports,
		maxBytes:           maxQueueBytes,
		nodes:              newIntOpenTable[time.Time](maxTrackedNodes),
		pos:                newIntOpenTable[int](maxTrackedNodes),
		forensicNodeCounts: newIntOpenTable[int](maxTrackedNodes),
	}
	q.forensicNodeMapCharge = q.nodes.Cost() + q.pos.Cost() + q.forensicNodeCounts.Cost()
	if agentForensicBudget.reserve(forensicQueueClass, q.forensicNodeMapCharge) {
		agentForensicBudget.commit(forensicQueueClass, q.forensicNodeMapCharge)
	} else {
		q.forensicNodeMapCharge = 0
	}
	return q
}

func (q *reportQueue) ensureScheduleTablesLocked() {
	if q.nodes != nil && q.pos != nil && q.forensicNodeCounts != nil {
		return
	}
	q.nodes = newIntOpenTable[time.Time](maxTrackedNodes)
	q.pos = newIntOpenTable[int](maxTrackedNodes)
	q.forensicNodeCounts = newIntOpenTable[int](maxTrackedNodes)
	charge := q.nodes.Cost() + q.pos.Cost() + q.forensicNodeCounts.Cost()
	if agentForensicBudget.reserve(forensicQueueClass, charge) {
		agentForensicBudget.commit(forensicQueueClass, charge)
		q.forensicNodeMapCharge = charge
	} else {
		q.forensicNodeMapCharge = 0
	}
}

func estimateReportSize(r Report) int {
	return 512 + len(r.Users)*160 + len(r.Auth)*80 + len(r.Categories)*96
}

// softLimit is the admission limit implied by the capacity model for
// the set of nodes observed recently.
func (q *reportQueue) softLimit() int {
	limit := nodeHeadroom*q.nodes.Len() + nodeMargin
	if limit < minQueueReports {
		limit = minQueueReports
	}
	if limit > q.maxReports {
		limit = q.maxReports
	}
	return limit
}

// push admits r, evicting queued reports (counted via onDrop) while
// the queue exceeds its capacity model. It never blocks the producer.
// A single report whose estimated size alone exceeds the byte hard
// cap is rejected and counted, never queued (LOG1-M-06-R3-R1).
//
// Eviction order (LOG1-M-06 fairness): a node that holds several
// queued reports gives up its oldest first — starting with the
// incoming report's own node — so a node never loses its last queued
// report while another node keeps duplicates. Only when every queued
// node holds exactly one report does the fallback apply: the report
// of the node with the lowest retention priority is sacrificed,
// where priority is a per-window rotation over stable node identity
// (see the reportQueue fields), so even when capacity is below the
// node count the retained set rotates across windows and no fixed
// node starves (LOG1-M-06-R2-R1).
func (q *reportQueue) push(r Report, now time.Time, onDrop func()) {
	size := estimateReportSize(r)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ensureScheduleTablesLocked()
	if q.pos == nil {
		q.pos = newIntOpenTable[int](maxTrackedNodes)
	}
	if q.nodes == nil {
		q.nodes = newIntOpenTable[time.Time](maxTrackedNodes)
	}
	q.observeWindowLocked(r.Start)
	if q.nodes.Len() >= q.nodes.Capacity() {
		oldest, oldestSeen := 0, time.Time{}
		found := false
		q.nodes.Range(func(id int, seen time.Time) bool {
			if !found || seen.Before(oldestSeen) {
				oldest, oldestSeen, found = id, seen, true
			}
			return true
		})
		if found {
			q.nodes.Delete(oldest)
		}
	}
	q.nodes.Set(r.NodeID, now)
	if _, ok := q.pos.Get(r.NodeID); !ok {
		q.pos.Set(r.NodeID, len(q.order))
		q.order = append(q.order, r.NodeID)
	}
	pruned := false
	var stale [maxTrackedNodes]int
	staleCount := 0
	q.nodes.Range(func(id int, seen time.Time) bool {
		if now.Sub(seen) > nodeStaleIn {
			stale[staleCount] = id
			staleCount++
			pruned = true
		}
		return true
	})
	for i := 0; i < staleCount; i++ {
		q.nodes.Delete(stale[i])
	}
	for q.nodes.Len() > maxTrackedNodes {
		oldest, oldestSeen := -1, time.Time{}
		q.nodes.Range(func(id int, seen time.Time) bool {
			if oldest < 0 || seen.Before(oldestSeen) {
				oldest, oldestSeen = id, seen
			}
			return true
		})
		q.nodes.Delete(oldest)
		pruned = true
	}
	if pruned {
		kept := q.order[:0]
		for _, id := range q.order {
			if _, ok := q.nodes.Get(id); ok {
				kept = append(kept, id)
			}
		}
		// Zero the tail slots of the reused backing array.
		for i := len(kept); i < len(q.order); i++ {
			q.order[i] = 0
		}
		q.order = kept
		q.pos = newIntOpenTable[int](max(maxTrackedNodes, len(kept)))
		for i, id := range kept {
			q.pos.Set(id, i)
		}
	}
	if size > q.maxBytes {
		onDrop()
		return
	}
	q.items = append(q.items, queuedReport{report: r, size: size})
	q.bytes += size
	limit := q.softLimit()
	for len(q.items) > 0 && (len(q.items) > limit || len(q.items) > q.maxReports || q.bytes > q.maxBytes) {
		idx := q.evictionIndex(r.NodeID)
		q.bytes -= q.items[idx].size
		q.removeAt(idx)
		onDrop()
	}
}

// rank returns the retention priority of a node under the current
// rotation: the eviction fallback sacrifices the LARGEST rank.
// Ranks are a cyclic rotation of first-appearance positions, so a
// node's rank cycles through every value as windows advance.
func (q *reportQueue) rank(node int) int {
	n := len(q.order)
	if n == 0 {
		return 0
	}
	p, ok := q.pos.Get(node)
	if !ok {
		return n // unseen identity: sacrifice first
	}
	return ((p-q.rot)%n + n) % n
}

func (q *reportQueue) observeWindowLocked(start time.Time) {
	if q.hasStart && start.After(q.lastStart) {
		q.rot++
	}
	if !q.hasStart || start.After(q.lastStart) {
		q.lastStart = start
		q.hasStart = true
	}
}

// evictionIndex picks which queued report to sacrifice: the oldest
// report of the incoming node when it holds at least two, otherwise
// the oldest report of any node holding at least two, otherwise the
// report whose node has the largest rotation rank (lowest retention
// priority this window).
func (q *reportQueue) evictionIndex(incoming int) int {
	return q.fairEvictionIndexLocked()
}

// fairEvictionIndexLocked applies one selector to every queue eviction:
// highest backlog first; ties are decided by cross-window retention rotation;
// the victim node itself is then sacrificed from oldest to newest.
func (q *reportQueue) fairEvictionIndexLocked() int {
	nodes := make([]int, 0)
	counts := make([]int, 0)
	for _, item := range q.items {
		var node int
		if item.forensic != nil {
			node = item.forensic.NodeID
		} else {
			node = item.report.NodeID
		}
		found := -1
		for i, n := range nodes {
			if n == node {
				found = i
				break
			}
		}
		if found < 0 {
			nodes = append(nodes, node)
			counts = append(counts, 1)
		} else {
			counts[found]++
		}
	}
	if len(nodes) == 0 {
		return -1
	}
	maxCount := 0
	for _, count := range counts {
		if count > maxCount {
			maxCount = count
		}
	}
	victimNode, victimRank := 0, -1
	for i, node := range nodes {
		if counts[i] != maxCount {
			continue
		}
		rank := q.rank(node)
		if victimRank < 0 || rank > victimRank ||
			(rank == victimRank && node < victimNode) {
			victimNode, victimRank = node, rank
		}
	}
	for i, item := range q.items {
		var node int
		if item.forensic != nil {
			node = item.forensic.NodeID
		} else {
			node = item.report.NodeID
		}
		if node == victimNode {
			return i
		}
	}
	return -1
}

// removeAt deletes items[idx], clearing the vacated tail slot so the
// backing array does not retain a reference to the removed report
// (LOG1-M-06-R3-R1).
func (q *reportQueue) removeAt(idx int) {
	if idx >= 0 && idx < len(q.items) && q.items[idx].forensic != nil {
		node := q.items[idx].forensic.NodeID
		count, _ := q.forensicNodeCounts.Get(node)
		if count <= 1 {
			q.forensicNodeCounts.Delete(node)
		} else {
			q.forensicNodeCounts.Set(node, count-1)
		}
	}
	copy(q.items[idx:], q.items[idx+1:])
	q.items[len(q.items)-1] = queuedReport{}
	q.items = q.items[:len(q.items)-1]
}

func (q *reportQueue) pop() (Report, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, item := range q.items {
		if item.forensic == nil {
			r := item.report
			q.bytes -= item.size
			q.removeAt(i)
			return r, true
		}
	}
	return Report{}, false
}

// enqueueForensic admits to the independent forensic queue and accounts
// rejected or evicted shards only on the forensic loss counter.
func (q *reportQueue) enqueueForensic(r ForensicReport, now time.Time, onDrop func()) {
	if !agentForensicBudget.reserve(forensicBufferClass, forensicMarshalBufferCharge) {
		onDrop()
		return
	}
	defer agentForensicBudget.release(forensicBufferClass, forensicMarshalBufferCharge)
	body, err := json.Marshal(r)
	if err != nil {
		onDrop()
		return
	}
	size := len(body)
	if size > ForensicShardMaxBytes {
		onDrop()
		return
	}
	budgetBytes := int(unsafe.Sizeof(ForensicReport{})) +
		len(r.Rows)*int(unsafe.Sizeof(ForensicRow{}))
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ensureScheduleTablesLocked()
	q.observeWindowLocked(r.Start)
	if q.pos == nil {
		q.pos = newIntOpenTable[int](maxTrackedNodes)
	}
	if _, ok := q.pos.Get(r.NodeID); !ok {
		q.pos.Set(r.NodeID, len(q.order))
		q.order = append(q.order, r.NodeID)
	}
	growing := false
	nextCap := cap(q.items)
	oldCharge := 0
	newCharge := 0
	if len(q.items) == cap(q.items) {
		growing = true
		nextCap = cap(q.items) * 2
		if nextCap == 0 {
			nextCap = 8
		}
		if nextCap > q.maxReports {
			nextCap = q.maxReports
		}
		oldCharge = cap(q.items) * int(unsafe.Sizeof(queuedReport{}))
		newCharge = nextCap * int(unsafe.Sizeof(queuedReport{}))
	}
	if growing {
		if !agentForensicBudget.reserve(forensicQueueClass, newCharge) {
			onDrop()
			return
		}
		q.forensicItemsTemporaryCharge = oldCharge + newCharge
		items := make([]queuedReport, len(q.items), nextCap)
		copy(items, q.items)
		q.items = items
		if !agentForensicBudget.replace(forensicQueueClass, oldCharge+newCharge, newCharge) {
			onDrop()
			q.forensicItemsTemporaryCharge = 0
			q.forensicItemsCharge = 0
			q.items = nil
			return
		}
		q.forensicItemsTemporaryCharge = 0
		q.forensicItemsCharge = newCharge
	}
	if !agentForensicBudget.reserve(forensicQueueClass, budgetBytes) {
		onDrop()
		return
	}
	agentForensicBudget.commit(forensicQueueClass, budgetBytes)
	q.items = append(q.items, queuedReport{forensic: &r, size: size, budgetBytes: budgetBytes})
	q.bytes += size
	if q.forensicNodeCounts == nil {
		q.forensicNodeCounts = newIntOpenTable[int](maxTrackedNodes)
	}
	count, exists := q.forensicNodeCounts.Get(r.NodeID)
	if !exists || count == 0 {
	}
	count, exists = q.forensicNodeCounts.Get(r.NodeID)
	if exists {
		q.forensicNodeCounts.Set(r.NodeID, count+1)
	} else {
		q.forensicNodeCounts.Set(r.NodeID, 1)
	}
	limit := q.softLimit()
	for len(q.items) > 0 && (len(q.items) > limit || len(q.items) > q.maxReports || q.bytes > q.maxBytes) {
		idx := q.evictIndexForensicLocked()
		if idx < 0 {
			idx = q.evictionIndex(r.NodeID)
		}
		q.bytes -= q.items[idx].size
		agentForensicBudget.release(forensicQueueClass, q.items[idx].budgetBytes)
		q.removeAt(idx)
		onDrop()
	}
}

// evictIndexForensicLocked chooses the largest node backlog, then the oldest
// queued report within that node. q.mu must be held by the caller.
func (q *reportQueue) evictIndexForensicLocked() int {
	return q.fairEvictionIndexLocked()
}

func (q *reportQueue) popForensic() (*ForensicReport, bool) {
	r, size, ok := q.popForensicWithCharge()
	if ok {
		agentForensicBudget.release(forensicQueueClass, size)
	}
	return r, ok
}

func (q *reportQueue) popForensicWithCharge() (*ForensicReport, int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, item := range q.items {
		if item.forensic != nil {
			r := item.forensic
			q.bytes -= item.size
			size := item.budgetBytes
			node := r.NodeID
			count, _ := q.forensicNodeCounts.Get(node)
			if count <= 1 {
				q.forensicNodeCounts.Delete(node)
			} else {
				q.forensicNodeCounts.Set(node, count-1)
			}
			copy(q.items[i:], q.items[i+1:])
			q.items[len(q.items)-1] = queuedReport{}
			q.items = q.items[:len(q.items)-1]
			return r, size, true
		}
	}
	return nil, 0, false
}

func (q *reportQueue) evictOldestForensic(onDrop func()) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	idx := q.evictIndexForensicLocked()
	if idx < 0 {
		return false
	}
	item := q.items[idx]
	q.bytes -= item.size
	agentForensicBudget.release(forensicQueueClass, item.budgetBytes)
	q.removeAt(idx)
	onDrop()
	return true
}

func (q *reportQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// drain removes every queued report and returns how many there were,
// for shutdown accounting.
func (q *reportQueue) drain() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := len(q.items)
	hasForensic := false
	for _, item := range q.items {
		if item.forensic != nil {
			hasForensic = true
			break
		}
	}
	if hasForensic && q.forensicItemsCharge == 0 && cap(q.items) > 0 {
		fallbackCharge := cap(q.items) * int(unsafe.Sizeof(queuedReport{}))
		agentForensicBudget.release(forensicQueueClass, fallbackCharge)
	}
	for _, item := range q.items {
		agentForensicBudget.release(forensicQueueClass, item.budgetBytes)
	}
	for i := range q.items {
		q.items[i] = queuedReport{}
	}
	q.items = nil
	q.bytes = 0
	if q.forensicNodeMapCharge > 0 {
		agentForensicBudget.release(forensicQueueClass, q.forensicNodeMapCharge)
		q.forensicNodeMapCharge = 0
	}
	q.nodes = nil
	q.pos = nil
	q.forensicNodeCounts = nil
	if q.forensicItemsTemporaryCharge > 0 {
		agentForensicBudget.release(forensicQueueClass, q.forensicItemsTemporaryCharge)
		q.forensicItemsTemporaryCharge = 0
	}
	agentForensicBudget.release(forensicQueueClass, q.forensicItemsCharge)
	q.forensicItemsCharge = 0
	return n
}

func (q *reportQueue) stats() (int, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items), q.bytes
}

type Channel struct {
	endpoint, token, state      string
	forensicState               string
	machine                     int
	client                      *http.Client
	queue                       *reportQueue
	forensicQueue               *reportQueue
	queueMu                     sync.Mutex
	drops                       atomic.Uint64
	forensicDrops               atomic.Uint64
	persisted                   uint64
	forensicPersisted           uint64
	forensicRetryDelay          time.Duration
	clockMu                     sync.Mutex
	clockSamples                []clockSample
	forensicPersistSignal       chan forensicPersistRequest
	forensicPersistFn           func() error
	forensicPersistenceDegraded atomic.Bool

	persistenceMu        sync.Mutex
	forensicSeq          uint64
	publishedTotal       uint64
	historicalUnverified bool
	subsystemState       SubsystemState
	subsystemStateMu     sync.Mutex
	ownerMu              sync.Mutex
	ownerStarted         bool
	ownerExited          chan struct{}
	ownerExitResult      ExitResult
	forensicExitBudget   time.Duration
	ownerAck             chan forensicPersistAck
	firstLineageAuth     bool
	lineageStatePresent  bool
	stateLog             chan string
}

type forensicPersistRequest struct {
	final bool
	seq   uint64
	value uint64
	clean bool
	ack   chan forensicPersistAck
}

type forensicPersistAck struct {
	Seq   uint64 `json:"seq"`
	Value uint64 `json:"value"`
	Clean bool   `json:"clean_shutdown"`
}

type SubsystemState string

const (
	SubsystemInit             SubsystemState = "INIT"
	SubsystemActive           SubsystemState = "ACTIVE"
	SubsystemDraining         SubsystemState = "DRAINING"
	SubsystemPersisting       SubsystemState = "PERSISTING"
	SubsystemStopped          SubsystemState = "STOPPED"
	SubsystemDegradedDisabled SubsystemState = "DEGRADED_DISABLED"
	SubsystemStoppedUnclean   SubsystemState = "STOPPED_UNCLEAN"
)

type ExitResult string

const (
	ExitCleanStop     ExitResult = "CLEAN_STOP"
	ExitUncleanStop   ExitResult = "UNCLEAN_STOP"
	ExitOwnerUnjoined ExitResult = "OWNER_UNJOINED"
)

type forensicForensicCallStatus string

const (
	ForensicAccepted       forensicForensicCallStatus = "ACCEPTED"
	ForensicDisabled       forensicForensicCallStatus = "DISABLED"
	ForensicStopping       forensicForensicCallStatus = "STOPPING"
	ForensicRejectedBudget forensicForensicCallStatus = "REJECTED_BUDGET"
)

type forensicStateFile struct {
	Value                 uint64 `json:"value"`
	Seq                   uint64 `json:"seq"`
	CleanShutdown         bool   `json:"clean_shutdown"`
	CounterBaseUnverified bool   `json:"counter_base_unverified"`
}
type forensicDeliveryResult struct {
	retry    bool
	accepted bool
}

func NewChannel(baseURL, token, stateDir string, machine int) (*Channel, error) {
	url, err := url.Parse(baseURL)
	if err != nil || url.Scheme != "https" || url.Hostname() == "" || url.User != nil ||
		url.RawQuery != "" || url.Fragment != "" || machine <= 0 || machine > 2147483647 ||
		len(token) == 0 || len(token) > 255 || stateDir == "" {
		return nil, errors.New("invalid machine diagnostic endpoint, credentials or state directory")
	}
	url.Path, url.RawPath = ingestPath, ""
	transport := &http.Transport{MaxIdleConns: 1, IdleConnTimeout: time.Minute}
	c := &Channel{endpoint: url.String(), token: token, machine: machine,
		state:         filepath.Join(stateDir, "diag-m1-dropped-"+strconv.Itoa(machine)),
		forensicState: filepath.Join(stateDir, "diag-forensic-dropped-"+strconv.Itoa(machine)),
		queue:         newReportQueue(), forensicQueue: newReportQueue(),
		forensicPersistSignal: make(chan forensicPersistRequest, 1),
		subsystemState:        SubsystemInit,
		ownerExited:           make(chan struct{}),
		forensicExitBudget:    2 * time.Second,
		stateLog:              make(chan string, 32),
		client: &http.Client{Transport: transport, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	raw, err := os.ReadFile(c.state)
	switch {
	case err == nil:
		value, parseErr := strconv.ParseUint(string(raw), 10, 64)
		if parseErr != nil || value > maxCounter {
			return nil, errors.New("invalid diagnostic drop state")
		}
		c.drops.Store(value)
		c.persisted = value
	case !errors.Is(err, os.ErrNotExist):
		return nil, errors.New("cannot read diagnostic drop state")
	}
	raw, err = os.ReadFile(c.forensicState)
	switch {
	case err == nil:
		c.lineageStatePresent = true
		var state forensicStateFile
		if json.Unmarshal(raw, &state) == nil {
			if state.Value > maxCounter {
				c.forensicDrops.Store(0)
				c.forensicPersisted = 0
				c.forensicPersistenceDegraded.Store(true)
			} else {
				c.forensicDrops.Store(state.Value)
				c.forensicPersisted = state.Value
				c.forensicSeq = state.Seq
				c.publishedTotal = state.Value
				c.historicalUnverified = state.CounterBaseUnverified
				if !state.CleanShutdown {
					c.historicalUnverified = true
				}
			}
		} else {
			value, parseErr := strconv.ParseUint(string(raw), 10, 64)
			if parseErr != nil || value > maxCounter {
				c.forensicDrops.Store(0)
				c.forensicPersisted = 0
				c.forensicPersistenceDegraded.Store(true)
			} else {
				c.forensicDrops.Store(value)
				c.forensicPersisted = value
				c.publishedTotal = value
				c.historicalUnverified = true
			}
		}
		if c.forensicPersistenceDegraded.Load() {
			c.forensicDrops.Store(0)
			c.forensicPersisted = 0
			c.forensicPersistenceDegraded.Store(true)
		}
	case !errors.Is(err, os.ErrNotExist):
		c.forensicDrops.Store(0)
		c.forensicPersisted = 0
		c.forensicPersistenceDegraded.Store(true)
	default:
		c.forensicDrops.Store(0)
		c.forensicPersisted = 0
		c.forensicPersistenceDegraded.Store(true)
	}
	return c, nil
}

// AuthorizeFirstInitialization explicitly authorizes creation of a brand-new
// LOG-2 counter lineage.  ENOENT never implies this authorization.
func (c *Channel) AuthorizeFirstInitialization() {
	if c == nil {
		return
	}
	c.firstLineageAuth = true
}

// InitializeBrandNewLineage is an explicit, deployment-time API for RF-01.
// It is the only supported path that creates a zero-valued lineage.
func (c *Channel) InitializeBrandNewLineage() bool {
	if c == nil || c.lineageStatePresent || c.firstLineageAuth {
		return c != nil && c.firstLineageAuth && !c.lineageStatePresent
	}
	return false
}

func (c *Channel) setSubsystemState(next SubsystemState) bool {
	c.subsystemStateMu.Lock()
	defer c.subsystemStateMu.Unlock()
	current := c.subsystemState
	legal := map[SubsystemState]map[SubsystemState]bool{
		SubsystemInit: {
			SubsystemActive: true, SubsystemDegradedDisabled: true,
		},
		SubsystemActive: {
			SubsystemDraining: true, SubsystemDegradedDisabled: true,
		},
		SubsystemDraining: {
			SubsystemPersisting: true, SubsystemStoppedUnclean: true,
		},
		SubsystemPersisting: {
			SubsystemStopped: true, SubsystemStoppedUnclean: true,
		},
		SubsystemDegradedDisabled: {
			SubsystemStopped: true,
		},
	}
	if legal[current] != nil && legal[current][next] {
		c.subsystemState = next
		return true
	}
	return false
}

func (c *Channel) logSubsystemState() {
	if c.stateLog == nil {
		return
	}
	c.subsystemStateMu.Lock()
	state := c.subsystemState
	c.subsystemStateMu.Unlock()
	select {
	case c.stateLog <- "state=" + string(state):
	default:
	}
}

func (c *Channel) forensicWatermarkSnapshot() (dropped uint64, unverified bool) {
	c.persistenceMu.Lock()
	defer c.persistenceMu.Unlock()
	dropped = c.forensicPersisted
	c.publishedTotal = dropped
	unverified = c.historicalUnverified || dropped < c.forensicDrops.Load()
	return
}

func (c *Channel) currentSubsystemState() SubsystemState {
	c.subsystemStateMu.Lock()
	defer c.subsystemStateMu.Unlock()
	return c.subsystemState
}

func (c *Channel) startForensicOwner() {
	c.ownerMu.Lock()
	if c.ownerStarted {
		c.ownerMu.Unlock()
		return
	}
	c.ownerStarted = true
	if c.ownerExited == nil {
		c.ownerExited = make(chan struct{})
	}
	c.ownerMu.Unlock()

	go func() {
		defer close(c.ownerExited)
		for {
			request, ok := <-c.forensicPersistSignal
			if !ok {
				return
			}
			var ack forensicPersistAck
			state := c.currentSubsystemState()
			if !request.final && (state == SubsystemDraining || state == SubsystemPersisting ||
				state == SubsystemStopped || state == SubsystemStoppedUnclean) {
				if request.ack != nil {
					request.ack <- forensicPersistAck{}
				}
				continue
			}
			err := c.persistSnapshot(request)
			if err == nil {
				ack = forensicPersistAck{Seq: request.seq, Value: request.value, Clean: request.clean}
			}
			if request.ack != nil && err == nil {
				request.ack <- ack
			} else if request.ack != nil {
				request.ack <- forensicPersistAck{}
			}
			if request.final {
				c.ownerMu.Lock()
				if err == nil && ack.Clean {
					c.ownerExitResult = ExitCleanStop
				} else {
					c.ownerExitResult = ExitUncleanStop
				}
				c.ownerMu.Unlock()
				return
			}
		}
	}()
}

func (c *Channel) persistSnapshot(request forensicPersistRequest) error {
	if c.forensicPersistenceDegraded.Load() {
		return errors.New("forensic persistence degraded")
	}
	c.persistenceMu.Lock()
	c.forensicSeq = max(c.forensicSeq, request.seq)
	c.persistenceMu.Unlock()
	if c.forensicPersistFn != nil {
		if err := c.forensicPersistFn(); err != nil {
			c.forensicPersistenceDegraded.Store(true)
			return err
		}
		c.persistenceMu.Lock()
		c.forensicPersisted = request.value
		c.publishedTotal = request.value
		c.persistenceMu.Unlock()
		return nil
	}
	state := forensicStateFile{
		Value: request.value, Seq: request.seq, CleanShutdown: request.clean,
		CounterBaseUnverified: c.historicalUnverified,
	}
	if err := c.writeForensicState(state); err != nil {
		c.forensicPersistenceDegraded.Store(true)
		return err
	}
	c.persistenceMu.Lock()
	c.forensicPersisted = request.value
	c.publishedTotal = request.value
	c.persistenceMu.Unlock()
	return nil
}

func (c *Channel) dirtyMarkForensic() error {
	c.persistenceMu.Lock()
	value := c.forensicDrops.Load()
	c.forensicSeq++
	seq := c.forensicSeq
	c.persistenceMu.Unlock()
	if c.forensicPersistenceDegraded.Load() && !c.firstLineageAuth {
		return errors.New("forensic lineage unavailable")
	}
	if c.firstLineageAuth && !c.lineageStatePresent {
		value = 0
		c.forensicPersistenceDegraded.Store(false)
	}
	request := forensicPersistRequest{seq: seq, value: value, clean: false}
	request.ack = make(chan forensicPersistAck, 1)
	select {
	case c.forensicPersistSignal <- request:
	case <-time.After(c.forensicExitBudget):
		return errors.New("startup persistence timeout")
	}
	select {
	case ack := <-request.ack:
		if ack.Seq != seq {
			return errors.New("startup persistence not acknowledged")
		}
		c.persistenceMu.Lock()
		c.forensicPersisted = ack.Value
		c.publishedTotal = ack.Value
		c.persistenceMu.Unlock()
		return nil
	case <-time.After(c.forensicExitBudget):
		return errors.New("startup persistence timeout")
	}
}

func (c *Channel) drop() {
	for {
		previous := c.drops.Load()
		if previous == maxCounter || c.drops.CompareAndSwap(previous, previous+1) {
			return
		}
	}
}

func (c *Channel) enqueue(r Report) {
	if len(r.Users) > 5000 {
		c.drop()
		return
	}
	c.queueMu.Lock()
	c.evictForensicForM1(1, estimateReportSize(r))
	c.queue.push(r, time.Now(), c.drop)
	c.queueMu.Unlock()
}

func (c *Channel) enqueueForensic(r ForensicReport) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if c.forensicQueue == nil {
		c.forensicQueue = newReportQueue()
	}
	c.forensicQueue.enqueueForensic(r, time.Now(), c.dropForensic)
	c.evictForensicForM1(0, 0)
}

// observeForensicWindow closes the seal/forensic window loop: observation and
// stable node registration happen before any admission decision.
func (c *Channel) observeForensicWindow(start time.Time, node int) {
	c.queueMu.Lock()
	defer c.queueMu.Unlock()
	if c.forensicQueue == nil {
		c.forensicQueue = newReportQueue()
	}
	c.forensicQueue.mu.Lock()
	c.forensicQueue.observeWindowLocked(start)
	if c.forensicQueue.pos == nil {
		c.forensicQueue.pos = newIntOpenTable[int](maxTrackedNodes)
	}
	if _, ok := c.forensicQueue.pos.Get(node); !ok {
		c.forensicQueue.pos.Set(node, len(c.forensicQueue.order))
		c.forensicQueue.order = append(c.forensicQueue.order, node)
	}
	c.forensicQueue.mu.Unlock()
}

func (c *Channel) evictForensicForM1(incomingReports, incomingBytes int) {
	if c.forensicQueue == nil {
		return
	}
	for {
		m1Count, m1Bytes := c.queue.stats()
		forensicCount, forensicBytes := c.forensicQueue.stats()
		if m1Count+forensicCount+incomingReports <= c.queue.softLimit() &&
			m1Count+forensicCount+incomingReports <= c.queue.maxReports &&
			m1Bytes+forensicBytes+incomingBytes <= c.queue.maxBytes {
			return
		}
		if !c.forensicQueue.evictOldestForensic(c.dropForensic) {
			return
		}
	}
}

// Run owns delivery and persistence. Producers only interact with the
// bounded report queue and the atomic counter. While a backlog exists
// the sender drains it tick by tick (5 sends/second plus round-trip),
// which clears a full window burst long before the next window closes;
// a retryable failure keeps the existing 30s backoff, and the 7-day
// report TTL is unchanged (LOG1-M-06, semantics per M06-06 preserved).
func (c *Channel) Run(ctx context.Context) {
	defer c.client.CloseIdleConnections()
	if c.forensicPersistSignal == nil {
		c.persistenceMu.Lock()
		c.forensicPersistSignal = make(chan forensicPersistRequest, 16)
		c.persistenceMu.Unlock()
	}
	c.startForensicOwner()
	if c.forensicPersistenceDegraded.Load() && !c.firstLineageAuth {
		c.setSubsystemState(SubsystemDegradedDisabled)
		c.logSubsystemState()
	} else {
		go func() {
			if err := c.dirtyMarkForensic(); err != nil {
				c.forensicPersistenceDegraded.Store(true)
				c.setSubsystemState(SubsystemDegradedDisabled)
				c.logSubsystemState()
				return
			}
			c.setSubsystemState(SubsystemActive)
			c.logSubsystemState()
		}()
	}
	ticker := time.NewTicker(tickPeriod)
	defer ticker.Stop()
	var pending *Report
	var pendingForensic *ForensicReport
	pendingForensicCharge := 0
	var nextM1, nextForensic time.Time
	forensicResult := make(chan forensicDeliveryResult, 1)
	forensicInFlight := false
	finishForensic := func(result forensicDeliveryResult, shuttingDown bool) {
		if result.retry && !shuttingDown {
			delay := c.forensicRetryDelay
			if delay <= 0 {
				delay = retryDelay
			}
			nextForensic = time.Now().Add(delay)
			return
		}
		if !result.accepted {
			c.dropForensic()
		}
		agentForensicBudget.release(forensicQueueClass, pendingForensicCharge)
		pendingForensic, pendingForensicCharge = nil, 0
		nextForensic = time.Now()
	}
	defer func() {
		c.setSubsystemState(SubsystemDraining)
		c.logSubsystemState()
		if forensicInFlight {
			finishForensic(<-forensicResult, true)
			forensicInFlight = false
		}
		if pending != nil {
			c.drop()
		}
		for n := c.queue.drain(); n > 0; n-- {
			c.drop()
		}
		if pendingForensic != nil {
			agentForensicBudget.release(forensicQueueClass, pendingForensicCharge)
			c.dropForensic()
		}
		if c.forensicQueue != nil {
			for n := c.forensicQueue.drain(); n > 0; n-- {
				c.dropForensic()
			}
		}
		_ = c.persist()
		c.setSubsystemState(SubsystemPersisting)
		c.logSubsystemState()

		deadline := time.NewTimer(c.forensicExitBudget)
		defer deadline.Stop()
		c.persistenceMu.Lock()
		c.forensicSeq++
		finalSeq := c.forensicSeq
		finalValue := c.forensicDrops.Load()
		c.persistenceMu.Unlock()
		finalAck := make(chan forensicPersistAck, 1)
		finalRequest := forensicPersistRequest{
			final: true, seq: finalSeq, value: finalValue,
			clean: !c.forensicPersistenceDegraded.Load(), ack: finalAck,
		}
		ackSuccess := false
		select {
		case c.forensicPersistSignal <- finalRequest:
		case <-deadline.C:
			c.ownerMu.Lock()
			c.ownerExitResult = ExitOwnerUnjoined
			c.ownerMu.Unlock()
		}
		c.ownerMu.Lock()
		ownerResult := c.ownerExitResult
		c.ownerMu.Unlock()
		if ownerResult == "" {
			select {
			case ack := <-finalAck:
				ackSuccess = ack.Seq == finalSeq && ack.Value == finalValue && ack.Clean
			case <-deadline.C:
				c.ownerMu.Lock()
				c.ownerExitResult = ExitOwnerUnjoined
				c.ownerMu.Unlock()
			}
			if ackSuccess {
				select {
				case <-c.ownerExited:
					c.ownerMu.Lock()
					c.ownerExitResult = ExitCleanStop
					c.ownerMu.Unlock()
					c.setSubsystemState(SubsystemStopped)
				case <-deadline.C:
					c.ownerMu.Lock()
					c.ownerExitResult = ExitOwnerUnjoined
					c.ownerMu.Unlock()
				}
			} else {
				c.ownerMu.Lock()
				ownerResult = c.ownerExitResult
				if ownerResult == "" {
					c.ownerExitResult = ExitUncleanStop
				}
				c.ownerMu.Unlock()
			}
		}
		c.ownerMu.Lock()
		ownerResult = c.ownerExitResult
		c.ownerMu.Unlock()
		if ownerResult == ExitOwnerUnjoined {
			c.setSubsystemState(SubsystemStoppedUnclean)
		} else if ownerResult == ExitUncleanStop {
			c.setSubsystemState(SubsystemStoppedUnclean)
		}
		c.logSubsystemState()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case result := <-forensicResult:
			forensicInFlight = false
			finishForensic(result, false)
		case now := <-ticker.C:
			m1Persisted := c.persist() == nil
			if pending == nil {
				if report, ok := c.queue.pop(); ok {
					pending = &report
				}
			}
			if pending != nil && m1Persisted && !now.Before(nextM1) {
				if now.Sub(pending.End) >= reportTTL {
					c.drop()
					pending = nil
					continue
				}
				retry, accepted := c.send(ctx, *pending)
				if retry {
					nextM1 = time.Now().Add(retryDelay)
					continue
				}
				if !accepted {
					c.drop()
				}
				pending = nil
				nextM1 = time.Now()
				continue
			}
			if pendingForensic == nil && c.forensicQueue != nil {
				pendingForensic, pendingForensicCharge, _ = c.forensicQueue.popForensicWithCharge()
			}
			if pendingForensic != nil && !forensicInFlight &&
				!now.Before(nextForensic) {
				if now.Sub(pendingForensic.End) >= reportTTL {
					agentForensicBudget.release(forensicQueueClass, pendingForensicCharge)
					c.dropForensic()
					pendingForensic, pendingForensicCharge = nil, 0
					continue
				}
				forensicInFlight = true
				report := *pendingForensic
				go func() {
					retry, accepted := c.sendForensic(ctx, report)
					forensicResult <- forensicDeliveryResult{retry: retry, accepted: accepted}
				}()
			}
		}
	}
}

func (c *Channel) send(ctx context.Context, r Report) (retry, accepted bool) {
	r.MachineID, r.Token, r.Dropped = c.machine, c.token, c.persisted
	body, err := json.Marshal(r)
	if err != nil || len(body) > maxBody {
		return false, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	resp, err := c.client.Do(req)
	if err != nil {
		return true, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return true, false
	}
	var ack struct {
		Ack  bool
		Code string
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&ack) != nil {
		return false, false
	}
	accepted = ack.Ack && ((resp.StatusCode == http.StatusAccepted && ack.Code == "QUEUED") ||
		(resp.StatusCode == http.StatusOK && ack.Code == "ALREADY_RECEIVED"))
	if accepted {
		c.sampleResponse(resp, time.Since(start), time.Now())
	}
	return false, accepted
}

func (c *Channel) sampleResponse(resp *http.Response, rtt time.Duration, received time.Time) {
	raw := resp.Header.Get("Date")
	if raw == "" {
		return
	}
	date, err := http.ParseTime(raw)
	if err != nil {
		return
	}
	c.sampleClock(date, rtt, received)
}

func (c *Channel) sendForensic(ctx context.Context, r ForensicReport) (retry, accepted bool) {
	if !agentForensicBudget.reserve(forensicBufferClass, forensicMarshalBufferCharge) {
		return false, false
	}
	defer agentForensicBudget.release(forensicBufferClass, forensicMarshalBufferCharge)
	r.MachineID, r.Token = c.machine, c.token
	body, err := json.Marshal(r)
	if err != nil || len(body) > maxBody {
		return false, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	req.Header.Set("Content-Type", "application/json")
	start := time.Now()
	resp, err := c.client.Do(req)
	if err != nil {
		return true, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return true, false
	}
	var ack struct {
		Ack  bool
		Code string
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&ack) != nil {
		return false, false
	}
	accepted = ack.Ack && ((resp.StatusCode == http.StatusAccepted && ack.Code == "QUEUED") ||
		(resp.StatusCode == http.StatusOK && ack.Code == "ALREADY_RECEIVED"))
	if accepted {
		c.sampleResponse(resp, time.Since(start), time.Now())
	}
	return false, accepted
}

func (c *Channel) persist() error {
	total := c.drops.Load()
	if total == c.persisted {
		return nil
	}
	dir := filepath.Dir(c.state)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".diag-m1-drops-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(strconv.FormatUint(total, 10))
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(file.Name(), c.state); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err = directory.Sync(); err != nil {
		return err
	}
	c.persisted = total
	return nil
}
