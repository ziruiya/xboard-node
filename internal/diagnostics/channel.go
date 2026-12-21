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
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/jitter"
)

const (
	ingestPath                = "/api/v2/diagnostics/logs/ingest"
	maxBody                   = 4 << 20
	maxCounter                = (1 << 53) - 1
	defaultForensicExitBudget = 2 * time.Second
	retryDelay                = 30 * time.Second
	tickPeriod                = 200 * time.Millisecond
	reportTTL                 = 7 * 24 * time.Hour
	nodeStaleIn               = 15 * time.Minute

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
	// maxReportUsers bounds one M1 report's user rows at enqueue: at
	// the estimator's ~160 bytes per row, 5000 rows stay well under
	// maxBody, and a larger candidate is a producer bug, not a fleet
	// size this channel serves (F-N-05-23).
	maxReportUsers = 5000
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
	report       Report
	forensic     *ForensicReport
	size         int
	budgetBytes  int
	budgetHandle uint64
}

// forensicDropHook can block an admitted drop before it takes the watermark lock.
var forensicDropHook atomic.Pointer[func(*Channel)]

func (c *Channel) dropForensic() {
	c.subsystemStateMu.Lock()
	if (c.subsystemState != SubsystemActive && c.subsystemState != "") || c.forensicFrozen.Load() {
		c.subsystemStateMu.Unlock()
		return
	}
	c.forensicProducers.Add(1)
	c.subsystemStateMu.Unlock()
	defer c.forensicProducers.Add(-1)

	if hook := forensicDropHook.Load(); hook != nil {
		(*hook)(c)
	}
	c.recordForensicDrop()
}

// recordForensicDrop is used for shard settlement by the delivery owner and
// by already-admitted queue operations. Settlement continues during draining.
func (c *Channel) recordForensicDrop() {
	c.persistenceMu.Lock()
	if c.forensicFrozen.Load() {
		c.persistenceMu.Unlock()
		return
	}
	previous := c.forensicDrops.Load()
	value := previous
	if previous < maxCounter {
		value = previous + 1
		c.forensicDrops.Store(value)
	}
	if c.forensicSeq == ^uint64(0) {
		// Sequence space exhausted (the state-file parser already
		// rejects Seq above maxCounter, so this needs ~2^64 drops):
		// never wrap to zero — degrade persistence instead
		// (F-N-05-3).
		c.forensicPersistenceDegraded.Store(true)
		c.persistenceMu.Unlock()
		return
	}
	c.forensicSeq++
	request := forensicPersistRequest{seq: c.forensicSeq, value: value}
	// Coalescing merge: always retain the latest pending watermark, even
	// when the wake channel is already full (M-D04 cumulative ACK).
	c.pendingPersist = request
	c.hasPendingPersist = true
	wake := c.forensicWake
	c.persistenceMu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// takePendingPersist atomically removes the latest coalesced request.
func (c *Channel) takePendingPersist() (forensicPersistRequest, bool) {
	c.persistenceMu.Lock()
	defer c.persistenceMu.Unlock()
	if !c.hasPendingPersist {
		return forensicPersistRequest{}, false
	}
	request := c.pendingPersist
	c.hasPendingPersist = false
	c.pendingPersist = forensicPersistRequest{}
	return request, true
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
	forensicItemsHandle          uint64
	forensicItemsTemporaryCharge int
	forensicItemsTemporaryHandle uint64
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
	budgetCovered         bool
	tablesCovered         bool
	auxCovered            bool
	forensicAuxCharge     int
	forensicAuxHandle     uint64
	scratchNodes          []int
	scratchCounts         []int
	scratchStale          []int
	pos                   *intOpenTable[int]
	rot                   int
	lastStart             time.Time
	hasStart              bool
	forensicNodeCounts    *intOpenTable[int]
	forensicNodeMapCharge int
	forensicNodeMapHandle uint64
	forensicPosHandle     uint64
}

// persistForensic was removed in NU-4 (F-N-05-4/F-N-05-5): it was a
// direct-write path that bypassed the single persistence owner, read
// the watermark fields without the persistence lock, and had no
// callers left. persistSnapshot, executed by the owner, is the only
// forensic state writer.

type forensicStateWriteStage int

const (
	forensicBeforeFileSync forensicStateWriteStage = iota
	forensicBeforeRename
	forensicBeforeDirectorySync
)

// forensicStateWriteHook is nil in production.
var forensicStateWriteHook atomic.Pointer[func(string, forensicStateWriteStage) error]

func (c *Channel) writeForensicState(state forensicStateFile) error {
	// B09: the state snapshot and its JSON write buffer are RESERVEd
	// before marshaling and RELEASEd when the write completes; a
	// failed RESERVE fails the persist (the caller degrades) instead
	// of leaving an uncharged buffer alive.
	handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, forensicStateWriteCharge)
	if !ok {
		return errors.New("forensic state write buffer budget unavailable")
	}

	dir := filepath.Dir(c.forensicState)
	if err := os.MkdirAll(dir, 0700); err != nil {
		agentForensicBudget.abortHandle(handle)
		return err
	}
	file, err := os.CreateTemp(dir, ".diag-forensic-drops-")
	if err != nil {
		agentForensicBudget.abortHandle(handle)
		return err
	}
	defer os.Remove(file.Name())
	payload, err := json.Marshal(state)
	agentForensicBudget.commitHandle(handle)
	defer agentForensicBudget.releaseHandle(handle)
	if err == nil {
		_, err = file.Write(payload)
	}
	if hook := forensicStateWriteHook.Load(); err == nil && hook != nil {
		err = (*hook)(c.forensicState, forensicBeforeFileSync)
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
	if hook := forensicStateWriteHook.Load(); hook != nil {
		if err := (*hook)(c.forensicState, forensicBeforeRename); err != nil {
			return err
		}
	}
	if err = os.Rename(file.Name(), c.forensicState); err != nil {
		return err
	}
	if hook := forensicStateWriteHook.Load(); hook != nil {
		if err := (*hook)(c.forensicState, forensicBeforeDirectorySync); err != nil {
			return err
		}
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// queueTablesCharge is the exact Cost() of the three schedule tables,
// computed without allocating them (RESERVE before allocation).
func queueTablesCharge() int {
	return intOpenTableCost[time.Time](maxTrackedNodes) +
		intOpenTableCost[int](maxTrackedNodes) +
		intOpenTableCost[int](maxTrackedNodes) +
		maxTrackedNodes*int(unsafe.Sizeof(int(0))) // scratchStale backing
}

// queueAuxCharge is the exact backing cost of the order slice and the
// eviction-selector scratch slices (B06), reserved separately so the
// forensic coverage gate matches the schedule-table charge while the
// aux objects are still never allocated uncharged in production.
func queueAuxCharge() int {
	return maxTrackedNodes*int(unsafe.Sizeof(int(0))) +
		2*(maxQueueReports+1)*int(unsafe.Sizeof(int(0)))
}

func newReportQueue() *reportQueue {
	q := &reportQueue{
		maxReports: maxQueueReports,
		maxBytes:   maxQueueBytes,
	}
	q.installScheduleTables()
	return q
}

func (q *reportQueue) installTablesLocked() {
	if q.tablesCovered {
		return
	}
	charge := queueTablesCharge()
	posCharge := intOpenTableCost[int](maxTrackedNodes)
	handle, ok := agentForensicBudget.reserveHandle(forensicQueueClass, charge-posCharge)
	if !ok {
		return
	}
	posHandle, ok := agentForensicBudget.reserveHandle(forensicQueueClass, posCharge)
	if !ok {
		agentForensicBudget.abortHandle(handle)
		return
	}
	q.nodes = newIntOpenTable[time.Time](maxTrackedNodes)
	q.pos = newIntOpenTable[int](maxTrackedNodes)
	q.forensicNodeCounts = newIntOpenTable[int](maxTrackedNodes)
	q.scratchStale = make([]int, 0, maxTrackedNodes)
	agentForensicBudget.commitHandle(handle)
	agentForensicBudget.commitHandle(posHandle)
	q.forensicNodeMapHandle = handle
	q.forensicPosHandle = posHandle
	q.forensicNodeMapCharge = charge
	q.tablesCovered = true
}

func (q *reportQueue) installAuxLocked() {
	if q.auxCovered {
		return
	}
	charge := queueAuxCharge()
	handle, ok := agentForensicBudget.reserveHandle(forensicQueueClass, charge)
	if !ok {
		return
	}
	q.order = make([]int, q.pos.Len(), maxTrackedNodes)
	q.pos.Range(func(node, position int) bool {
		q.order[position] = node
		return true
	})
	q.scratchNodes = make([]int, 0, maxQueueReports+1)
	q.scratchCounts = make([]int, 0, maxQueueReports+1)
	agentForensicBudget.commitHandle(handle)
	q.forensicAuxHandle = handle
	q.forensicAuxCharge = charge
	q.auxCovered = true
}

func (q *reportQueue) installScheduleTables() {
	q.installTablesLocked()
	q.installAuxLocked()
	q.budgetCovered = q.tablesCovered && q.auxCovered
}

func (q *reportQueue) ensureScheduleTablesLocked() {
	if !q.budgetCovered {
		q.installScheduleTables()
	}
}

func (q *reportQueue) ensureForensicCoverage() bool {
	q.ensureScheduleTablesLocked()
	return q.budgetCovered
}

func (q *reportQueue) registerNodeLocked(node int) {
	if _, ok := q.pos.Get(node); !ok && q.pos.Set(node, q.pos.Len()) && q.auxCovered {
		q.order = append(q.order, node)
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
// Eviction order (LOG1-M-06 fairness): the fair selector sacrifices
// the oldest report of the node with the largest queued backlog;
// ties are decided by the per-window retention rotation over stable
// node identity (see the reportQueue fields), so a node holding
// duplicates gives up reports before a node holding one, and even
// when capacity is below the node count the retained set rotates
// across windows and no fixed node starves (LOG1-M-06-R2-R1). An
// earlier description claimed the incoming report's own node is
// drained first; the selector has never done that — it is a single
// backlog-and-rotation rule for every eviction (F-N-05-14/F-N-05-17).
// trackNodeLocked records a reporting node in the nodes table (with
// the same capacity/staleness pruning push applies) and registers its
// stable position. It reports whether any entry was pruned.
func (q *reportQueue) trackNodeLocked(node int, now time.Time) bool {
	if q.nodes == nil {
		q.registerNodeLocked(node)
		return false
	}
	pruned := false
	if q.nodes.Len() >= q.nodes.Capacity() {
		// Evict the least recently seen node only when the incoming
		// node is not already tracked: refreshing an existing node
		// must never evict a different, still-live node (F-N-05-11).
		if _, tracked := q.nodes.Get(node); !tracked {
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
				// F-N-05-12: this eviction previously did not set pruned,
				// so the pos/order cleanup below never ran for it and
				// stale positions accumulated.
				pruned = true
			}
		}
	}
	q.nodes.Set(node, now)
	q.registerNodeLocked(node)
	// The stale set is collected in a reusable queue scratch slice:
	// a fixed [maxTrackedNodes]int array here cost ~64 KiB of stack
	// on every push (F-N-05-10).
	stale := q.scratchStale[:0]
	q.nodes.Range(func(id int, seen time.Time) bool {
		if now.Sub(seen) > nodeStaleIn {
			stale = append(stale, id)
			pruned = true
		}
		return true
	})
	staleCount := len(stale)
	q.scratchStale = stale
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
	if pruned && !q.auxCovered {
		// Collect first, then apply: mutating pos inside its own
		// Range (with a nested Range re-numbering by a position the
		// outer callback captured before earlier compactions) left
		// stale, conflicting positions when several nodes were
		// pruned in one pass (F-N-05-12).
		type posEntry struct{ node, position int }
		entries := make([]posEntry, 0, q.pos.Len())
		q.pos.Range(func(n, position int) bool {
			entries = append(entries, posEntry{n, position})
			return true
		})
		sort.Slice(entries, func(i, j int) bool { return entries[i].position < entries[j].position })
		next := 0
		for _, entry := range entries {
			if _, ok := q.nodes.Get(entry.node); !ok {
				q.pos.Delete(entry.node)
				continue
			}
			q.pos.Set(entry.node, next)
			next++
		}
	}
	return pruned
}

func (q *reportQueue) push(r Report, now time.Time, onDrop func()) {
	size := estimateReportSize(r)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ensureScheduleTablesLocked()
	q.observeWindowLocked(r.Start)
	pruned := q.trackNodeLocked(r.NodeID, now)
	if pruned && q.auxCovered {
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
		// RESIZE with identical capacity cost: reserve the replacement,
		// migrate, then release the old table's identical charge.
		rebuildCharge := intOpenTableCost[int](maxTrackedNodes)
		if handle, ok := agentForensicBudget.reserveHandle(forensicQueueClass, rebuildCharge); ok {
			rebuilt := newIntOpenTable[int](maxTrackedNodes)
			for i, id := range kept {
				rebuilt.Set(id, i)
			}
			q.pos = rebuilt
			agentForensicBudget.commitHandle(handle)
			agentForensicBudget.releaseHandle(q.forensicPosHandle)
			q.forensicPosHandle = handle
		} else {
			// The rebuild RESERVE failed: rewrite positions in
			// place, but delete the pruned nodes' entries first —
			// leaving them in pos kept dead nodes occupying the
			// fixed-capacity table and colliding with live
			// positions (F-N-05-13/F-N-05-14).
			keptSet := make(map[int]bool, len(kept))
			for _, id := range kept {
				keptSet[id] = true
			}
			var dropped []int
			q.pos.Range(func(n, _ int) bool {
				if !keptSet[n] {
					dropped = append(dropped, n)
				}
				return true
			})
			for _, n := range dropped {
				q.pos.Delete(n)
			}
			for i, id := range kept {
				q.pos.Set(id, i)
			}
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
		idx := q.evictionIndex()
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
	n := q.pos.Len()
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

// evictionIndex picks which queued report to sacrifice, via the one
// fair selector: largest node backlog first, ties by rotation rank,
// oldest report of the victim node. (It previously took an incoming
// node parameter it never used, implying an incoming-first rule that
// the selector does not implement.)
func (q *reportQueue) evictionIndex() int {
	return q.fairEvictionIndexLocked()
}

// fairEvictionIndexLocked applies one selector to every queue eviction:
// highest backlog first; ties are decided by cross-window retention rotation;
// the victim node itself is then sacrificed from oldest to newest.
func (q *reportQueue) fairEvictionIndexLocked() int {
	if q.scratchNodes == nil {
		return q.scanEvictionIndexLocked(0, false)
	}
	nodes := q.scratchNodes[:0]
	counts := q.scratchCounts[:0]
	defer func() { q.scratchNodes, q.scratchCounts = nodes, counts }()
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
func (q *reportQueue) enqueueForensic(r ForensicReport, now time.Time, onDrop func()) bool {
	// Bound the marshal input before encoding: a report can never
	// legitimately carry more rows than the per-window user tables
	// hold, and an unbounded Rows slice would make the encoder
	// allocate far beyond the reserved marshal buffer before the
	// size check below can reject it (F-N-05-19).
	if len(r.Rows) > MaxForensicUsers+MaxForensicCountsOnlyUsers {
		onDrop()
		return false
	}
	handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, forensicMarshalBufferCharge)
	if !ok {
		onDrop()
		return false
	}

	body, err := json.Marshal(r)
	agentForensicBudget.commitHandle(handle)
	defer agentForensicBudget.releaseHandle(handle)
	if err != nil {
		onDrop()
		return false
	}
	size := len(body)
	if size > ForensicShardMaxBytes {
		onDrop()
		return false
	}
	budgetBytes := int(unsafe.Sizeof(ForensicReport{})) +
		len(r.Rows)*int(unsafe.Sizeof(ForensicRow{}))
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.ensureForensicCoverage() {
		onDrop()
		return false
	}
	q.observeWindowLocked(r.Start)
	// F-N-05-21: record the node in the nodes table so softLimit
	// scales with the forensic node count — but do NOT prune here:
	// pruning requires the order-rebuild cleanup that only push
	// performs; pruning from this path corrupted the scheduling
	// tables and dropped queued reports.
	if q.nodes != nil {
		q.nodes.Set(r.NodeID, now)
	}
	q.registerNodeLocked(r.NodeID)
	growing := false
	nextCap := cap(q.items)
	oldCharge := 0
	newCharge := 0
	if len(q.items) == cap(q.items) && cap(q.items) < q.maxReports {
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
		newHandle, ok := agentForensicBudget.reserveHandle(forensicQueueClass, newCharge)
		if !ok {
			onDrop()
			return false
		}
		q.forensicItemsTemporaryCharge = oldCharge + newCharge
		q.forensicItemsTemporaryHandle = newHandle
		items := make([]queuedReport, len(q.items), nextCap)
		copy(items, q.items)
		q.items = items
		agentForensicBudget.commitHandle(newHandle)
		if q.forensicItemsHandle != 0 {
			agentForensicBudget.releaseHandle(q.forensicItemsHandle)
		}
		q.forensicItemsHandle = newHandle
		q.forensicItemsTemporaryCharge = 0
		q.forensicItemsTemporaryHandle = 0
		q.forensicItemsCharge = newCharge
	}
	budgetHandle, ok := agentForensicBudget.reserveHandle(forensicQueueClass, budgetBytes)
	if !ok {
		onDrop()
		return false
	}
	agentForensicBudget.commitHandle(budgetHandle)
	if len(q.items) == cap(q.items) && cap(q.items) >= q.maxReports && q.maxReports > 0 {
		idx := q.evictionIndexWithCandidate(r.NodeID)
		if idx < 0 {
			// The candidate itself is the fair victim: reject it.
			agentForensicBudget.releaseHandle(budgetHandle)
			onDrop()
			return false
		}
		q.bytes -= q.items[idx].size
		agentForensicBudget.releaseHandle(q.items[idx].budgetHandle)
		q.removeAt(idx)
		onDrop()
	}
	q.items = append(q.items, queuedReport{forensic: &r, size: size, budgetBytes: budgetBytes, budgetHandle: budgetHandle})
	q.bytes += size
	count, _ := q.forensicNodeCounts.Get(r.NodeID)
	q.forensicNodeCounts.Set(r.NodeID, count+1)
	limit := q.softLimit()
	for len(q.items) > 0 && (len(q.items) > limit || len(q.items) > q.maxReports || q.bytes > q.maxBytes) {
		idx := q.evictIndexForensicLocked()
		if idx < 0 {
			idx = q.evictionIndex()
		}
		q.bytes -= q.items[idx].size
		agentForensicBudget.releaseHandle(q.items[idx].budgetHandle)
		q.removeAt(idx)
		onDrop()
	}
	// The candidate was admitted; fair trimming above may already
	// have evicted it again, but that is normal queue accounting
	// (counted via onDrop), not a rejection. Only the pre-admission
	// failures above return false, so callers can distinguish a real
	// budget rejection from trimming.
	return true
}

// evictIndexForensicLocked chooses the largest node backlog, then the oldest
// queued report within that node. q.mu must be held by the caller.
func (q *reportQueue) evictIndexForensicLocked() int {
	return q.fairEvictionIndexLocked()
}

// evictionIndexWithCandidate runs the fair selector over the virtual set
// {queued reports + candidate}: counts include the candidate's node, ties
// resolve by the same rotation ranks, and the victim is the oldest queued
// report of the victim node. It returns -1 when the victim node has no
// queued report, i.e. the candidate itself is the selected victim.
func (q *reportQueue) evictionIndexWithCandidate(candidate int) int {
	if q.scratchNodes == nil {
		return q.scanEvictionIndexLocked(candidate, true)
	}
	nodes := q.scratchNodes[:0]
	counts := q.scratchCounts[:0]
	defer func() { q.scratchNodes, q.scratchCounts = nodes, counts }()
	add := func(node int) {
		for i, n := range nodes {
			if n == node {
				counts[i]++
				return
			}
		}
		nodes = append(nodes, node)
		counts = append(counts, 1)
	}
	for _, item := range q.items {
		if item.forensic != nil {
			add(item.forensic.NodeID)
		} else {
			add(item.report.NodeID)
		}
	}
	add(candidate)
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

func (r queuedReport) nodeID() int {
	if r.forensic != nil {
		return r.forensic.NodeID
	}
	return r.report.NodeID
}

// scanEvictionIndexLocked counts backlog by scanning the queue when scratch
// could not be reserved. Equal reports for the victim node keep FIFO order.
func (q *reportQueue) scanEvictionIndexLocked(candidate int, includeCandidate bool) int {
	victim, victimNode, bestCount, bestRank := -1, candidate, 0, -1
	if includeCandidate {
		bestCount, bestRank = 1, q.rank(candidate)
	}
	for i, item := range q.items {
		node := item.nodeID()
		count := 0
		if includeCandidate && node == candidate {
			count++
		}
		for _, queued := range q.items {
			if queued.nodeID() == node {
				count++
			}
		}
		rank := q.rank(node)
		if count > bestCount || (count == bestCount &&
			(rank > bestRank || (rank == bestRank && node < victimNode))) {
			victim, victimNode, bestCount, bestRank = i, node, count, rank
		}
	}
	return victim
}

func (q *reportQueue) popForensic() (*ForensicReport, bool) {
	r, _, handle, ok := q.popForensicWithCharge()
	if ok {
		agentForensicBudget.releaseHandle(handle)
	}
	return r, ok
}

func (q *reportQueue) popForensicWithCharge() (*ForensicReport, int, uint64, bool) {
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
			return r, size, item.budgetHandle, true
		}
	}
	return nil, 0, 0, false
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
	agentForensicBudget.releaseHandle(item.budgetHandle)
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
	for _, item := range q.items {
		if item.budgetHandle != 0 {
			agentForensicBudget.releaseHandle(item.budgetHandle)
		}
	}
	for i := range q.items {
		q.items[i] = queuedReport{}
	}
	q.items = nil
	q.bytes = 0
	if q.forensicNodeMapCharge > 0 {
		agentForensicBudget.releaseHandle(q.forensicNodeMapHandle)
		q.forensicNodeMapHandle = 0
		agentForensicBudget.releaseHandle(q.forensicPosHandle)
		q.forensicPosHandle = 0
		q.forensicNodeMapCharge = 0
	}
	if q.forensicAuxCharge > 0 {
		agentForensicBudget.releaseHandle(q.forensicAuxHandle)
		q.forensicAuxHandle = 0
		q.forensicAuxCharge = 0
	}
	q.nodes = nil
	q.pos = nil
	q.forensicNodeCounts = nil
	q.order = nil
	q.scratchNodes = nil
	q.scratchCounts = nil
	q.scratchStale = nil
	q.rot = 0
	q.lastStart = time.Time{}
	q.hasStart = false
	q.budgetCovered = false
	q.tablesCovered = false
	q.auxCovered = false
	if q.forensicItemsHandle != 0 {
		agentForensicBudget.releaseHandle(q.forensicItemsHandle)
		q.forensicItemsHandle = 0
	}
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
	forensicFrozen              atomic.Bool
	forensicProducers           atomic.Int64
	forensicPending             atomic.Bool // includes the in-flight shard, if any
	persisted                   uint64
	forensicPersisted           uint64
	forensicRetryDelay          time.Duration
	clockMu                     sync.Mutex
	clockSamples                []clockSample
	forensicPersistSignal       chan forensicPersistRequest
	forensicWake                chan struct{}
	pendingPersist              forensicPersistRequest
	hasPendingPersist           bool
	forensicPersistFn           func() error
	forensicPersistenceDegraded atomic.Bool

	persistenceMu        sync.Mutex
	forensicSeq          uint64
	forensicPersistedSeq uint64
	publishedTotal       uint64
	historicalUnverified bool
	// forensicOwnerKey is the registry key computed once at claim
	// time; release must not recompute it (a working-directory change
	// between claim and release would orphan the registry entry).
	forensicOwnerKey string
	// forensicLockFile holds the cross-process flock on the forensic
	// state file's lock sibling while this channel owns the lineage.
	forensicLockFile *os.File
	runActive        atomic.Bool
	subsystemState       SubsystemState
	subsystemStateMu     sync.Mutex
	ownerMu              sync.Mutex
	ownerStarted         bool
	ownerExited          chan struct{}
	ownerExitResult      ExitResult
	diskExitResult       ExitResult
	exitResultFinalized  bool
	forensicExitBudget   time.Duration
	ownerAck             chan forensicPersistAck
	firstLineageAuth     bool
	firstInitMarkerPath  string
	lineageStatePresent  bool
	forensicLineageValid bool
	forensicDirtyDone    bool
	// forensicControlCharge is the B09/B11 ledger charge (buffer class)
	// for the construction-point channels: persist signal, wake, owner
	// ACK and the stateLog lifecycle channel. It is released only after
	// the persistence owner has actually exited (RF-02).
	forensicControlCharge      int
	forensicControlHandles     [3]uint64
	forensicControlHandleCount int
	stateLog                   chan string
}

type forensicPersistRequest struct {
	final     bool
	seq       uint64
	value     uint64
	clean     bool
	ack       chan forensicPersistAck
	ackHandle uint64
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

// B09/B10/B11 fixed charges (buffer class sub-accounts). Every LOG-2
// allocation below is preceded by a ledger RESERVE of the same amount
// and settled by COMMIT/RELEASE, so no charge=0 object stays alive.
const (
	forensicChanOverhead     = 112 // runtime hchan bookkeeping per channel
	forensicStateWriteCharge = 512 // B09: snapshot JSON write buffer
	forensicStateParseCharge = 512 // B10: state-file parse temporary map
	forensicAckChannelCharge = int(unsafe.Sizeof(forensicPersistAck{})) + forensicChanOverhead
)

// forensicControlCharges returns the per-channel B09/B11 charges for a
// channel built with the given capacities.
func forensicControlCharges(persistCap, wakeCap, ackCap, logCap int) (persist, wake, ack, log int) {
	persist = persistCap*int(unsafe.Sizeof(forensicPersistRequest{})) + forensicChanOverhead
	wake = wakeCap*int(unsafe.Sizeof(struct{}{})) + forensicChanOverhead
	ack = ackCap*int(unsafe.Sizeof(forensicPersistAck{})) + forensicChanOverhead
	log = logCap*int(unsafe.Sizeof("")) + forensicChanOverhead
	return
}

type forensicDeliveryResult struct {
	retry    bool
	accepted bool
}

// FirstInitMarkerName is the live deployment authorization filename.
const FirstInitMarkerName = "diag-forensic-first-init.authorized"

const firstInitMarkerVoid = "VOID"

// State and marker files are tiny fixed-shape documents. They are read
// with a hard size bound: an abnormal local file (or a symlink to a
// large one) must not be loaded into memory unbounded (F-N-05-29).
const (
	maxM1StateBytes       = 64
	maxForensicStateBytes = 8192
	maxMarkerBytes        = 1024
)

func readBoundedStateFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("diagnostic state file exceeds size limit")
	}
	return data, nil
}

var firstInitMarkerRenameHook atomic.Pointer[func(string, string) error]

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
		subsystemState:     SubsystemInit,
		ownerExited:        make(chan struct{}),
		forensicExitBudget: defaultForensicExitBudget,
		client: &http.Client{Transport: transport, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	// B09/B11 construction-point charging: RESERVE the persist-request
	// channel, the wake channel and the stateLog
	// lifecycle channel (cap x element size + channel overhead) BEFORE
	// making any of them. If the RESERVE fails, none of them is made:
	// LOG-2 stays disabled for this channel and no charge=0 object
	// survives; M1 construction is unaffected.
	{
		persistCh, wakeCh, _, logCh := forensicControlCharges(1, 1, 0, 32)
		total := persistCh + wakeCh + logCh
		if handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, total); ok {
			c.forensicPersistSignal = make(chan forensicPersistRequest, 1)
			c.forensicWake = make(chan struct{}, 1)
			c.stateLog = make(chan string, 32)
			c.commitForensicControl(handle, total)
		}
	}
	raw, err := readBoundedStateFile(c.state, maxM1StateBytes)
	switch {
	case err == nil:
		value, parseErr := strconv.ParseUint(string(raw), 10, 64)
		if parseErr != nil || value > maxCounter {
			c.queue.drain()
			c.forensicQueue.drain()
			c.releaseForensicControlCharge()
			return nil, errors.New("invalid diagnostic drop state")
		}
		c.drops.Store(value)
		c.persisted = value
	case !errors.Is(err, os.ErrNotExist):
		c.queue.drain()
		c.forensicQueue.drain()
		c.releaseForensicControlCharge()
		return nil, errors.New("cannot read diagnostic drop state")
	}
	raw, err = readBoundedStateFile(c.forensicState, maxForensicStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		// A dangling symlink is still a present, unusable lineage path.
		if _, statErr := os.Lstat(c.forensicState); !errors.Is(statErr, os.ErrNotExist) {
			err = errors.New("forensic lineage path cannot be read")
		}
	}
	switch {
	case err == nil:
		c.lineageStatePresent = true
		state, ok := parseForensicStateFile(raw)
		c.forensicLineageValid = ok
		if !ok {
			// Strict validation (RF-01): {}, null, missing fields, unknown
			// fields, wrong types or out-of-range values are corruption,
			// never a trusted zero lineage.
			c.forensicDrops.Store(0)
			c.forensicPersisted = 0
			c.forensicPersistenceDegraded.Store(true)
		} else {
			c.forensicDrops.Store(state.Value)
			c.forensicPersisted = state.Value
			c.forensicSeq = state.Seq
			c.forensicPersistedSeq = state.Seq
			c.publishedTotal = state.Value
			c.historicalUnverified = state.CounterBaseUnverified
			if !state.CleanShutdown {
				c.historicalUnverified = true
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		// A state path exists but cannot be read: that is a present,
		// unusable lineage, not a first initialization.
		c.lineageStatePresent = true
		c.forensicDrops.Store(0)
		c.forensicPersisted = 0
		c.forensicPersistenceDegraded.Store(true)
	default:
		// ENOENT alone never authorizes a new lineage (RF-01).
		c.forensicDrops.Store(0)
		c.forensicPersisted = 0
		c.forensicPersistenceDegraded.Store(true)
	}
	marker := filepath.Join(stateDir, FirstInitMarkerName)
	if c.lineageStatePresent {
		// A live marker alongside an existing lineage is left over from
		// an earlier deployment. Consume it before accepting the lineage.
		if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
			if err != nil || voidResidualFirstInitMarker(marker) != nil {
				c.disableForensicStartup()
				return c, nil
			}
		}
	} else if firstInitMarkerAuthorizes(marker) {
		c.firstInitMarkerPath = marker
		c.firstLineageAuth = true
	} else if _, err := os.Lstat(marker); err == nil && !firstInitMarkerArtifactAbsent(marker+".consumed") {
		// A live marker with an occupied consumption target cannot
		// complete startup. Preserve the owner lifecycle of failed
		// consumption without granting authorization.
		if c.forensicPersistSignal != nil {
			c.startForensicOwner()
		}
		c.disableForensicStartup()
		return c, nil
	}
	switch {
	case c.forensicLineageValid || c.firstLineageAuth:
		c.completeStartupDirtyMark(c.forensicPersistSignal != nil && c.startForensicOwner())
	case c.lineageStatePresent:
		// Corrupt or unreadable lineage: LOG-2 disabled from
		// construction, never zeroed, never re-initialized.
		c.disableForensicStartup()
	default:
		// ENOENT without authorization: stay INIT (admission refuses
		// INIT) until Run resolves the channel to DEGRADED_DISABLED
		// or an explicit AuthorizeFirstInitialization completes the
		// dirty mark.
	}
	return c, nil
}

func firstInitMarkerArtifactAbsent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

func firstInitMarkerAuthorizes(marker string) bool {
	if !firstInitMarkerArtifactAbsent(marker+".spent") ||
		!firstInitMarkerArtifactAbsent(marker+".spending") ||
		!firstInitMarkerArtifactAbsent(marker+".consumed") {
		return false
	}
	content, err := readBoundedStateFile(marker, maxMarkerBytes)
	return err == nil && string(content) != firstInitMarkerVoid
}

func checkFirstInitMarkerConsumed(marker string) error {
	if !firstInitMarkerArtifactAbsent(marker + ".spent") {
		return errors.New("forensic first initialization marker was voided")
	}
	_, err := os.Stat(marker + ".consumed")
	return err
}

func writeFirstInitMarkerSpent(marker string) error {
	file, err := os.OpenFile(marker+".spent", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		file, err := os.Open(marker + ".spent")
		if err != nil {
			return err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("forensic first initialization tombstone is not a regular file")
		}
		if err := file.Sync(); err != nil {
			return err
		}
		return syncFirstInitMarkerDirectory(marker)
	}
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.WriteString("void: existing forensic lineage\n"); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return syncFirstInitMarkerDirectory(marker)
}

func voidResidualFirstInitMarker(marker string) error {
	spentErr := writeFirstInitMarkerSpent(marker)
	renameErr := consumeFirstInitMarker(marker)
	if spentErr != nil && renameErr != nil {
		_ = replaceFirstInitMarkerWithVoid(marker)
	}
	// Report both failures: returning only the rename error hid a
	// failed tombstone write whenever the rename happened to succeed
	// (F-N-05-36).
	return errors.Join(renameErr, spentErr)
}

func replaceFirstInitMarkerWithVoid(marker string) error {
	tmp := marker + ".voidtmp"
	// Exclusive creation prevents a preexisting link from aliasing the live marker.
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|os.O_EXCL, 0o600)
	if err == nil {
		if _, err = file.WriteString(firstInitMarkerVoid); err == nil {
			err = file.Sync()
		}
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(tmp, marker)
		}
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncFirstInitMarkerDirectory(marker)
}

// consumeFirstInitMarker spends the one-time first-initialization
// marker crash-safely: a durable .spending intent artifact is written
// (and the directory synced) before the rename, so a failed or
// interrupted rename can never leave a still-authorizing live marker
// behind — firstInitMarkerAuthorizes refuses while .spending exists.
// The intent artifact is removed once the rename lands. It is kept
// distinct from the .spent tombstone, which in this lineage means
// "voided" (see checkFirstInitMarkerConsumed) and must never be
// produced by a successful consumption.
func consumeFirstInitMarker(marker string) error {
	if err := writeFirstInitMarkerSpending(marker); err != nil {
		return err
	}
	if hook := firstInitMarkerRenameHook.Load(); hook != nil {
		if err := (*hook)(marker, marker+".consumed"); err != nil {
			return err
		}
	} else if err := os.Rename(marker, marker+".consumed"); err != nil {
		return err
	}
	if err := os.Remove(marker + ".spending"); err != nil {
		return err
	}
	return syncFirstInitMarkerDirectory(marker)
}

func writeFirstInitMarkerSpending(marker string) error {
	file, err := os.OpenFile(marker+".spending", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		file, err := os.Open(marker + ".spending")
		if err != nil {
			return err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("forensic first initialization spending marker is not a regular file")
		}
		if err := file.Sync(); err != nil {
			return err
		}
		return syncFirstInitMarkerDirectory(marker)
	}
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.WriteString("spending: forensic first initialization consumption in progress\n"); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return syncFirstInitMarkerDirectory(marker)
}

func syncFirstInitMarkerDirectory(marker string) error {
	directory, err := os.Open(filepath.Dir(marker))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func (c *Channel) disableForensicStartup() {
	c.forensicPersistenceDegraded.Store(true)
	c.setSubsystemState(SubsystemDegradedDisabled)
	c.logSubsystemState()
}

// completeStartupDirtyMark uses the persistence owner to mark the lineage
// dirty before opening ACTIVE. A first initialization spends its marker
// before dispatching any write to the owner.
func (c *Channel) completeStartupDirtyMark(ownerStarted bool) {
	if !ownerStarted {
		c.disableForensicStartup()
		return
	}
	if c.firstLineageAuth && !c.lineageStatePresent {
		marker := c.firstInitMarkerPath
		// Recheck after acquiring ownership so a stale lookup cannot
		// authorize another dirty mark.
		if !firstInitMarkerAuthorizes(marker) {
			c.disableForensicStartup()
			return
		}
		if _, err := os.Lstat(c.forensicState); !errors.Is(err, os.ErrNotExist) {
			c.disableForensicStartup()
			return
		}
		if err := consumeFirstInitMarker(marker); err != nil {
			c.disableForensicStartup()
			return
		}
	}
	if err := c.dirtyMarkForensic(); err != nil {
		c.disableForensicStartup()
		return
	}
	c.setSubsystemState(SubsystemActive)
	c.logSubsystemState()
}

// releaseForensicControlCharge settles the B09/B11 construction charge.
// Callers must guarantee the charged channels are no longer reachable
// (construction failure, or the persistence owner has exited).
func (c *Channel) releaseForensicControlCharge() {
	for _, handle := range c.forensicControlHandles[:c.forensicControlHandleCount] {
		agentForensicBudget.releaseHandle(handle)
	}
	c.forensicControlHandles = [3]uint64{}
	c.forensicControlHandleCount = 0
	c.forensicControlCharge = 0
	// Make the settled persistence channels actually unreachable, as
	// this function's contract requires (F-N-05-40): a late wake or
	// persist attempt must observe nil, not a live channel whose
	// budget was already returned. stateLog is deliberately kept:
	// lifecycle logging after release is part of the shutdown
	// protocol and the sink is drained independently.
	c.forensicPersistSignal = nil
	c.forensicWake = nil
}

func (c *Channel) commitForensicControl(handle uint64, charge int) {
	agentForensicBudget.commitHandle(handle)
	c.forensicControlHandles[c.forensicControlHandleCount] = handle
	c.forensicControlHandleCount++
	c.forensicControlCharge += charge
}

// parseForensicStateFile strictly validates a forensic state document:
// it must be a JSON object carrying exactly the four lineage fields with
// correct types and an in-range value.
func parseForensicStateFile(raw []byte) (forensicStateFile, bool) {
	// B10: the parse temporary map is RESERVEd before it is allocated
	// and RELEASEd when parsing finishes; a failed RESERVE is a failed
	// parse (the caller degrades), never an uncharged live map.
	handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, forensicStateParseCharge)
	if !ok {
		return forensicStateFile{}, false
	}

	fields := make(map[string]json.RawMessage, 4)
	agentForensicBudget.commitHandle(handle)
	defer agentForensicBudget.releaseHandle(handle)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return forensicStateFile{}, false
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return forensicStateFile{}, false
		}
		name := key.(string)
		if _, exists := fields[name]; exists || len(fields) == 4 {
			return forensicStateFile{}, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return forensicStateFile{}, false
		}
		fields[name] = value
	}
	for _, key := range []string{"value", "seq", "clean_shutdown", "counter_base_unverified"} {
		if len(fields[key]) == 0 {
			return forensicStateFile{}, false
		}
	}
	for _, field := range []string{"value", "seq"} {
		value := fields[field]
		for _, digit := range value {
			if digit < '0' || digit > '9' {
				return forensicStateFile{}, false
			}
		}
		if _, err := strconv.ParseUint(string(value), 10, 64); err != nil {
			return forensicStateFile{}, false
		}
	}
	for _, field := range []string{"clean_shutdown", "counter_base_unverified"} {
		value := string(fields[field])
		if value != "true" && value != "false" {
			return forensicStateFile{}, false
		}
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var state forensicStateFile
	if decoder.Decode(&state) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return forensicStateFile{}, false
	}
	if state.Value > maxCounter {
		return forensicStateFile{}, false
	}
	// Seq must keep the same headroom below the uint64 wrap point as
	// Value: accepting a near-maximum Seq would let the next
	// increment wrap the persisted sequence to zero and break the
	// acknowledgement ordering (F-N-05-42).
	if state.Seq > maxCounter {
		return forensicStateFile{}, false
	}
	return state, true
}

// AuthorizeFirstInitialization explicitly authorizes creation of a brand-new
// LOG-2 counter lineage using the live marker in the state directory.
// If supplied, markerPath must name that marker.
func (c *Channel) AuthorizeFirstInitialization(markerPath ...string) {
	if c == nil || c.currentSubsystemState() != SubsystemInit || c.lineageStatePresent {
		return
	}
	live := filepath.Join(filepath.Dir(c.forensicState), FirstInitMarkerName)
	if len(markerPath) > 0 && markerPath[0] != live {
		return
	}
	if !firstInitMarkerAuthorizes(live) {
		return
	}
	c.firstInitMarkerPath = live
	c.firstLineageAuth = true
	if c.forensicPersistSignal != nil {
		c.completeStartupDirtyMark(c.startForensicOwner())
	}
}

// InitializeBrandNewLineage is an explicit, deployment-time API for RF-01.
// It is the only supported path that creates a zero-valued lineage.
func (c *Channel) InitializeBrandNewLineage() bool {
	if c == nil || c.lineageStatePresent || !c.firstLineageAuth {
		return false
	}
	switch c.currentSubsystemState() {
	case SubsystemActive:
		return checkFirstInitMarkerConsumed(c.firstInitMarkerPath) == nil
	case SubsystemInit:
		return firstInitMarkerAuthorizes(c.firstInitMarkerPath)
	default:
		return false
	}
}

// finalizeExitResult records the runtime exit result exactly once; a late
// disk completion must never retroactively change it (RF-02).
// ownerRunning reports ownerStarted under ownerMu: shutdown paths
// previously read the field unlocked while startForensicOwner writes
// it under the mutex (F-N-05-21).
func (c *Channel) ownerRunning() bool {
	c.ownerMu.Lock()
	defer c.ownerMu.Unlock()
	return c.ownerStarted
}

func (c *Channel) finalizeExitResult(result ExitResult) {
	c.ownerMu.Lock()
	defer c.ownerMu.Unlock()
	if !c.exitResultFinalized {
		c.ownerExitResult = result
		c.exitResultFinalized = true
	}
}

func (c *Channel) recordDiskExitResult(result ExitResult) {
	c.ownerMu.Lock()
	defer c.ownerMu.Unlock()
	c.diskExitResult = result
}

// admitsForensic is the unified ACTIVE admission gate for LOG-2 collection.
// A zero-value Channel (embedded construction in tests) has no lifecycle
// owner and is treated as admitted; a real channel must reach ACTIVE.
func (c *Channel) admitsForensic() bool {
	if c == nil {
		return false
	}
	state := c.currentSubsystemState()
	// ACTIVE is the sole admission state (frozen spec section 2.2):
	// INIT, DEGRADED_DISABLED, DRAINING, PERSISTING and STOPPED all
	// refuse collection and allocation. Construction completes the
	// startup dirty mark synchronously, so a usable channel is ACTIVE
	// before any producer can connect. A zero-value Channel (embedded
	// construction in tests) has no lifecycle owner and no state, and
	// is treated as admitted.
	if state != SubsystemActive && state != "" {
		return false
	}
	// Persistence degradation is fail-closed for admission too:
	// persistSnapshot refuses every write once degraded, so keeping
	// collection open would accumulate reports whose watermark can
	// never be persisted (F-N-05-47).
	return !c.forensicPersistenceDegraded.Load()
}

// subsystemTransitions is the legal lifecycle transition table,
// built once: setSubsystemState runs on hot paths and previously
// rebuilt both map layers on every call (F-N-05-20).
var subsystemTransitions = map[SubsystemState]map[SubsystemState]bool{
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

func (c *Channel) setSubsystemState(next SubsystemState) bool {
	c.subsystemStateMu.Lock()
	defer c.subsystemStateMu.Unlock()
	current := c.subsystemState
	legal := subsystemTransitions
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

// forensicOwnerRegistry tracks the single live persistence owner per
// forensic state file across independent Channel instances in this
// process (PERS-T7 / M-D05): a second owner for the same file is
// refused while the first owner is alive, blocked or unjoined.
var forensicOwnerRegistry = struct {
	sync.Mutex
	owners map[string]*Channel
}{owners: make(map[string]*Channel)}

// forensicOwnerKey canonicalises the state-file path so two spellings
// of one file (symlinked directories in particular) share one owner
// slot (F-N-05-45).
func forensicOwnerKey(path string) string {
	key, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if resolved, err := filepath.EvalSymlinks(key); err == nil {
		return resolved
	}
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(key)); err == nil {
		return filepath.Join(resolvedDir, filepath.Base(key))
	}
	return key
}

func claimForensicOwner(c *Channel) bool {
	if c.forensicState == "" {
		return true // no file identity (embedded/test channels)
	}
	key := forensicOwnerKey(c.forensicState)
	forensicOwnerRegistry.Lock()
	if existing, ok := forensicOwnerRegistry.owners[key]; ok && existing != c {
		forensicOwnerRegistry.Unlock()
		return false
	}
	forensicOwnerRegistry.owners[key] = c
	forensicOwnerRegistry.Unlock()
	// The registry is process-local: a second agent process on the
	// same machine would not see it. Hold an OS-level exclusive
	// flock on a lock sibling of the state file for the owner's
	// lifetime so cross-process ownership is exclusive too
	// (F-N-05-45). The in-process claim is rolled back if the flock
	// is already held.
	lockFile, err := lockForensicStateFile(c.forensicState)
	if err != nil {
		forensicOwnerRegistry.Lock()
		if forensicOwnerRegistry.owners[key] == c {
			delete(forensicOwnerRegistry.owners, key)
		}
		forensicOwnerRegistry.Unlock()
		return false
	}
	c.forensicOwnerKey = key
	c.forensicLockFile = lockFile
	return true
}

func releaseForensicOwner(c *Channel) {
	if c.forensicState == "" {
		return
	}
	key := c.forensicOwnerKey
	if key == "" {
		key = forensicOwnerKey(c.forensicState)
	}
	if c.forensicLockFile != nil {
		// Closing the file releases the flock.
		_ = c.forensicLockFile.Close()
		c.forensicLockFile = nil
	}
	c.forensicOwnerKey = ""
	forensicOwnerRegistry.Lock()
	defer forensicOwnerRegistry.Unlock()
	if forensicOwnerRegistry.owners[key] == c {
		delete(forensicOwnerRegistry.owners, key)
	}
}

// startForensicOwner starts the single persistence owner. It returns
// false when this channel already has an owner or when another live
// Channel instance owns the same state file.
func (c *Channel) startForensicOwner() bool {
	c.ownerMu.Lock()
	if c.ownerStarted {
		c.ownerMu.Unlock()
		return false
	}
	if !claimForensicOwner(c) {
		c.ownerMu.Unlock()
		return false
	}
	c.ownerStarted = true
	if c.ownerExited == nil {
		c.ownerExited = make(chan struct{})
	}
	c.ownerMu.Unlock()

	// Snapshot the persistence channels: releaseForensicControlCharge
	// nils the fields once the owner has exited (F-N-05-40), and the
	// owner must never race that write by re-reading the fields.
	signal := c.forensicPersistSignal
	wake := c.forensicWake
	go func() {
		defer close(c.ownerExited)
		defer releaseForensicOwner(c)
		for {
			select {
			case request, ok := <-signal:
				if !ok {
					return
				}
				if c.handleOwnerRequest(request) {
					return
				}
			case <-wake:
				for {
					request, ok := c.takePendingPersist()
					if !ok {
						break
					}
					state := c.currentSubsystemState()
					if state == SubsystemDraining || state == SubsystemPersisting ||
						state == SubsystemStopped || state == SubsystemStoppedUnclean {
						continue
					}
					_ = c.persistSnapshot(request)
				}
			}
		}
	}()
	return true
}

// handleOwnerRequest executes one explicit (ACK-carrying) owner request.
// It reports whether the owner must exit (a final request was handled).
func (c *Channel) handleOwnerRequest(request forensicPersistRequest) bool {
	var ack forensicPersistAck
	state := c.currentSubsystemState()
	if !request.final && (state == SubsystemDraining || state == SubsystemPersisting ||
		state == SubsystemStopped || state == SubsystemStoppedUnclean) {
		if request.ack != nil {
			request.ack <- forensicPersistAck{}
			if request.ackHandle != 0 {
				agentForensicBudget.releaseHandle(request.ackHandle)
			}
		}
		return false
	}
	err := c.persistSnapshot(request)
	if err == nil {
		ack = forensicPersistAck{Seq: request.seq, Value: request.value, Clean: request.clean}
	}
	if request.ack != nil {
		request.ack <- ack
		if request.ackHandle != 0 {
			agentForensicBudget.releaseHandle(request.ackHandle)
		}
	}
	if request.final {
		result := ExitUncleanStop
		if err == nil && ack.Clean {
			result = ExitCleanStop
		}
		// Disk completion is recorded separately; it never rewrites an
		// already-returned runtime result such as OWNER_UNJOINED.
		c.recordDiskExitResult(result)
		return true
	}
	return false
}

func (c *Channel) persistSnapshot(request forensicPersistRequest) error {
	if c.forensicPersistenceDegraded.Load() {
		return errors.New("forensic persistence degraded")
	}
	c.persistenceMu.Lock()
	if request.value < c.forensicPersisted {
		c.persistenceMu.Unlock()
		return errors.New("stale forensic persist below confirmed watermark")
	}
	if request.value == c.forensicPersisted && request.seq < c.forensicPersistedSeq {
		// Same cumulative value but an older sequence: accepting it
		// would regress the persisted Seq and break the ordering
		// the anti-rollback check above exists to protect
		// (F-N-05-48).
		c.persistenceMu.Unlock()
		return errors.New("stale forensic persist sequence below confirmed watermark")
	}
	c.forensicSeq = max(c.forensicSeq, request.seq)
	c.persistenceMu.Unlock()
	if c.forensicPersistFn != nil {
		if err := c.forensicPersistFn(); err != nil {
			c.forensicPersistenceDegraded.Store(true)
			return err
		}
		c.persistenceMu.Lock()
		if request.value >= c.forensicPersisted {
			c.forensicPersisted = request.value
			c.publishedTotal = request.value
			c.forensicPersistedSeq = max(c.forensicPersistedSeq, request.seq)
		}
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
	if request.value >= c.forensicPersisted {
		c.forensicPersisted = request.value
		c.publishedTotal = request.value
		c.forensicPersistedSeq = max(c.forensicPersistedSeq, request.seq)
	}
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
		if err := checkFirstInitMarkerConsumed(c.firstInitMarkerPath); err != nil {
			return err
		}
		if _, err := os.Lstat(c.forensicState); !errors.Is(err, os.ErrNotExist) {
			return errors.New("forensic lineage path changed before initialization")
		}
		value = 0
		c.forensicPersistenceDegraded.Store(false)
	}
	request := forensicPersistRequest{seq: seq, value: value, clean: false}
	// B09: the ACK channel is RESERVEd before it is made and RELEASEd
	// by the owner after send; a failed RESERVE fails the mark.
	ackHandle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, forensicAckChannelCharge)
	if !ok {
		return errors.New("startup persistence ack budget unavailable")
	}
	request.ack = make(chan forensicPersistAck, 1)
	request.ackHandle = ackHandle
	agentForensicBudget.commitHandle(ackHandle)
	// One deadline covers both the send wait and the ACK wait: two
	// full exit budgets back to back let startup block for twice the
	// declared budget (F-N-05-49).
	deadline := time.NewTimer(c.exitBudget())
	defer deadline.Stop()
	select {
	case c.forensicPersistSignal <- request:
	case <-deadline.C:
		agentForensicBudget.releaseHandle(ackHandle)
		return errors.New("startup persistence timeout")
	}
	select {
	case ack := <-request.ack:
		// The ACK must echo the full request, not just the sequence:
		// a bare Seq match cannot distinguish a genuine confirmation
		// from a zero/default ACK after a sequence anomaly
		// (F-N-05-50).
		if ack.Seq != seq || ack.Value != value || ack.Clean {
			return errors.New("startup persistence not acknowledged")
		}
		c.persistenceMu.Lock()
		c.forensicPersisted = ack.Value
		c.publishedTotal = ack.Value
		c.forensicPersistedSeq = max(c.forensicPersistedSeq, ack.Seq)
		c.persistenceMu.Unlock()
		c.forensicDirtyDone = true
		return nil
	case <-deadline.C:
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
	// F-N-05-51: once the channel is draining/stopped there is no
	// sender left; queueing anyway stranded the report uncounted.
	// Only the terminal stopped states refuse: draining/persisting
	// still have an active sender draining the queue, and a degraded
	// (forensic-disabled) channel must keep queueing M1 reports.
	switch c.currentSubsystemState() {
	case SubsystemStopped, SubsystemStoppedUnclean:
		// Refuse without queueing and without touching the drop
		// counters: late calls after stop are contractually inert
		// (LIFE_L8), but the report must not be stranded in a queue
		// that no sender will ever drain.
		return
	}
	if len(r.Users) > maxReportUsers {
		c.drop()
		return
	}
	c.queueMu.Lock()
	if c.admitsForensic() {
		c.forensicProducers.Add(1)
		defer c.forensicProducers.Add(-1)
		c.evictForensicForM1(1, estimateReportSize(r))
	}
	c.queue.push(r, time.Now(), c.drop)
	c.queueMu.Unlock()
}

func (c *Channel) enqueueForensic(r ForensicReport) forensicForensicCallStatus {
	c.queueMu.Lock()
	if !c.admitsForensic() {
		state := c.currentSubsystemState()
		c.queueMu.Unlock()
		switch state {
		case SubsystemInit, SubsystemDegradedDisabled:
			return ForensicDisabled
		default:
			return ForensicStopping
		}
	}
	c.forensicProducers.Add(1)
	defer c.forensicProducers.Add(-1)
	defer c.queueMu.Unlock()
	if c.forensicQueue == nil {
		c.forensicQueue = newReportQueue()
	}
	if !c.forensicQueue.enqueueForensic(r, time.Now(), c.recordForensicDrop) {
		// F-N-05-52: the queue rejected the report (budget/coverage);
		// the caller must learn that instead of an unconditional
		// ForensicAccepted.
		return ForensicRejectedBudget
	}
	c.evictForensicForM1(0, 0)
	return ForensicAccepted
}

// observeForensicWindow closes the seal/forensic window loop: observation and
// stable node registration happen before any admission decision.
func (c *Channel) observeForensicWindow(start time.Time, node int) {
	c.queueMu.Lock()
	if !c.admitsForensic() {
		c.queueMu.Unlock()
		return
	}
	c.forensicProducers.Add(1)
	defer c.forensicProducers.Add(-1)
	defer c.queueMu.Unlock()
	if c.forensicQueue == nil {
		c.forensicQueue = newReportQueue()
	}
	c.forensicQueue.mu.Lock()
	c.forensicQueue.observeWindowLocked(start)
	c.forensicQueue.ensureScheduleTablesLocked()
	c.forensicQueue.registerNodeLocked(node)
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
		if !c.forensicQueue.evictOldestForensic(c.recordForensicDrop) {
			return
		}
	}
}

// prepareFinalPersist freezes the watermark under the same lock that
// linearizes drops. Run calls it after terminating its local delivery.
func (c *Channel) prepareFinalPersist() (forensicPersistRequest, bool) {
	state := c.currentSubsystemState()
	if state != SubsystemDraining && state != SubsystemPersisting {
		return forensicPersistRequest{}, false
	}
	shardsTerminal := !c.forensicPending.Load() && (c.forensicQueue == nil || c.forensicQueue.len() == 0)
	c.persistenceMu.Lock()
	defer c.persistenceMu.Unlock()
	if c.forensicFrozen.Load() {
		return forensicPersistRequest{}, false
	}
	// Admission is closed, and the watermark lock excludes drop mutations.
	// Sample producer completion at this snapshot's freeze point.
	producersStopped := c.forensicProducers.Load() == 0
	value := c.forensicDrops.Load()
	c.forensicFrozen.Store(true)
	c.forensicSeq++
	return forensicPersistRequest{
		final: true, seq: c.forensicSeq, value: value,
		clean: shardsTerminal && !c.forensicPersistenceDegraded.Load() && producersStopped,
	}, true
}

// Run owns delivery and persistence. Producers only interact with the
// bounded report queue and the atomic counter. While a backlog exists
// the sender drains it tick by tick (5 sends/second plus round-trip),
// which clears a full window burst long before the next window closes;
// a retryable failure keeps the existing 30s backoff, and the 7-day
// report TTL is unchanged (LOG1-M-06, semantics per M06-06 preserved).
func (c *Channel) Run(ctx context.Context) {
	// Run-once-concurrent guard (F-N-05-55): a second Run racing the
	// first would start a second sender and a second shutdown over
	// the same queues and persistence state. A sequential Run after
	// the first has returned (test stop helpers do this) stays legal;
	// only overlap is refused.
	if !c.runActive.CompareAndSwap(false, true) {
		return
	}
	defer c.runActive.Store(false)
	defer c.client.CloseIdleConnections()
	// B09: lazily created channels (embedded/test construction) are
	// RESERVEd before they are made, exactly like the NewChannel
	// construction point; a failed RESERVE leaves them nil and the
	// startup dirty mark below fails into DEGRADED_DISABLED.
	if c.forensicPersistSignal == nil {
		charge := 16*int(unsafe.Sizeof(forensicPersistRequest{})) + forensicChanOverhead
		if handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, charge); ok {
			c.persistenceMu.Lock()
			c.forensicPersistSignal = make(chan forensicPersistRequest, 16)
			c.persistenceMu.Unlock()
			c.commitForensicControl(handle, charge)
		}
	}
	if c.forensicWake == nil {
		charge := forensicChanOverhead
		if handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, charge); ok {
			c.persistenceMu.Lock()
			c.forensicWake = make(chan struct{}, 1)
			c.persistenceMu.Unlock()
			c.commitForensicControl(handle, charge)
		}
	}
	var startupDone chan struct{}
	if c.forensicDirtyDone || c.currentSubsystemState() == SubsystemDegradedDisabled {
		// Construction or explicit authorization already resolved startup.
	} else if c.forensicPersistenceDegraded.Load() && !c.firstLineageAuth {
		c.disableForensicStartup()
	} else {
		ownerStarted := c.forensicPersistSignal != nil && c.startForensicOwner()
		startupDone = make(chan struct{})
		go func() {
			defer close(startupDone)
			c.completeStartupDirtyMark(ownerStarted)
		}()
	}
	ticker := jitter.NewTicker(tickPeriod)
	defer ticker.Stop()
	var pending *Report
	var pendingForensic *ForensicReport
	var pendingForensicHandle uint64
	var nextM1, nextForensic time.Time
	forensicResult := make(chan forensicDeliveryResult, 1)
	forensicInFlight := false
	finishForensic := func(result forensicDeliveryResult, shuttingDown bool) {
		if result.retry && !shuttingDown {
			delay := c.forensicRetryDelay
			if delay <= 0 {
				delay = retryDelay
			}
			delay = jitter.Periodic(delay)
			nextForensic = time.Now().Add(delay)
			return
		}
		if !result.accepted {
			c.recordForensicDrop()
		}
		agentForensicBudget.releaseHandle(pendingForensicHandle)
		pendingForensic, pendingForensicHandle = nil, 0
		c.forensicPending.Store(false)
		nextForensic = time.Now()
	}
	defer func() {
		c.shutdown(pending, pendingForensic, pendingForensicHandle, forensicInFlight, forensicResult, finishForensic, startupDone)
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
					nextM1 = time.Now().Add(jitter.Periodic(retryDelay))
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
				pendingForensic, _, pendingForensicHandle, _ = c.forensicQueue.popForensicWithCharge()
				c.forensicPending.Store(pendingForensic != nil)
			}
			if pendingForensic != nil && !forensicInFlight &&
				!now.Before(nextForensic) {
				if now.Sub(pendingForensic.End) >= reportTTL {
					agentForensicBudget.releaseHandle(pendingForensicHandle)
					c.recordForensicDrop()
					pendingForensic, pendingForensicHandle = nil, 0
					c.forensicPending.Store(false)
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

func (c *Channel) exitBudget() time.Duration {
	if c.forensicExitBudget > 0 {
		return c.forensicExitBudget
	}
	return defaultForensicExitBudget
}

func (c *Channel) shutdown(pending *Report, pendingForensic *ForensicReport, pendingHandle uint64,
	inFlight bool, delivery <-chan forensicDeliveryResult, finishDelivery func(forensicDeliveryResult, bool), startupDone <-chan struct{}) {
	expires := time.Now().Add(c.exitBudget())
	deadline := time.NewTimer(time.Until(expires))
	defer deadline.Stop()
	ownerStopping := false
	stopOwner := func() {
		if ownerStopping || !c.ownerRunning() || c.forensicPersistSignal == nil {
			return
		}
		ownerStopping = true
		if startupDone == nil {
			close(c.forensicPersistSignal)
		} else {
			go func() {
				<-startupDone
				close(c.forensicPersistSignal)
			}()
		}
	}
	var unsentAckHandle uint64
	defer func() {
		stopOwner()
		c.ownerMu.Lock()
		result := c.ownerExitResult
		c.ownerMu.Unlock()
		if result == ExitCleanStop {
			c.setSubsystemState(SubsystemStopped)
		} else {
			c.setSubsystemState(SubsystemStoppedUnclean)
			c.setSubsystemState(SubsystemStopped) // DEGRADED_DISABLED
		}
		release := func() {
			if unsentAckHandle != 0 {
				agentForensicBudget.releaseHandle(unsentAckHandle)
			}
			c.releaseForensicControlCharge()
		}
		if !c.ownerRunning() {
			release()
		} else {
			select {
			case <-c.ownerExited:
				release()
			default:
				go func() {
					<-c.ownerExited
					release()
				}()
			}
		}
		c.logSubsystemState()
	}()
	expired := func() bool {
		if time.Now().Before(expires) {
			return false
		}
		c.finalizeExitResult(ExitOwnerUnjoined)
		return true
	}

	c.queueMu.Lock()
	if c.currentSubsystemState() == SubsystemInit {
		c.setSubsystemState(SubsystemDegradedDisabled)
	}
	c.setSubsystemState(SubsystemDraining)
	c.queueMu.Unlock()
	c.logSubsystemState()
	if inFlight {
		select {
		case result := <-delivery:
			finishDelivery(result, true)
			pendingForensic = nil
		case <-deadline.C:
			c.finalizeExitResult(ExitOwnerUnjoined)
			go func() {
				// Settle the late delivery exactly as an on-time
				// shutdown settlement would: an unaccepted shard is
				// a counted forensic drop, not a silent release
				// (F-N-05-61).
				result := <-delivery
				if !result.accepted {
					c.recordForensicDrop()
				}
				agentForensicBudget.releaseHandle(pendingHandle)
				c.forensicPending.Store(false)
			}()
			return
		}
	}
	if expired() {
		return
	}
	if pending != nil {
		c.drop()
	}
	for n := c.queue.drain(); n > 0; n-- {
		c.drop()
	}
	if expired() {
		return
	}
	if pendingForensic != nil {
		agentForensicBudget.releaseHandle(pendingHandle)
		c.recordForensicDrop()
		c.forensicPending.Store(false)
	}
	if c.forensicQueue != nil {
		for n := c.forensicQueue.drain(); n > 0; n-- {
			c.recordForensicDrop()
		}
	}
	if expired() {
		return
	}
	_ = c.persist()
	if expired() {
		return
	}
	c.setSubsystemState(SubsystemPersisting)
	c.logSubsystemState()

	request, ok := c.prepareFinalPersist()
	if !ok {
		stopOwner()
		if c.ownerRunning() {
			select {
			case <-c.ownerExited:
			case <-deadline.C:
				c.finalizeExitResult(ExitOwnerUnjoined)
				return
			}
		}
		c.finalizeExitResult(ExitUncleanStop)
		return
	}
	if handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, forensicAckChannelCharge); ok {
		c.ownerAck = make(chan forensicPersistAck, 1)
		request.ack = c.ownerAck
		request.ackHandle = handle
		agentForensicBudget.commitHandle(handle)
	}
	select {
	case c.forensicPersistSignal <- request:
		ownerStopping = true
	case <-deadline.C:
		unsentAckHandle = request.ackHandle
		c.finalizeExitResult(ExitOwnerUnjoined)
		return
	}
	if request.ack == nil {
		// The ACK channel RESERVE failed above, so no ACK can ever
		// arrive: waiting on the nil channel would burn the whole
		// deadline and report OWNER_UNJOINED even when the owner
		// completes the write and exits cleanly (F-N-05-66). Fall
		// back to the owner's recorded disk result.
		select {
		case <-c.ownerExited:
			c.ownerMu.Lock()
			disk := c.diskExitResult
			c.ownerMu.Unlock()
			if disk == ExitCleanStop {
				c.finalizeExitResult(ExitCleanStop)
			} else {
				c.finalizeExitResult(ExitUncleanStop)
			}
		case <-deadline.C:
			c.finalizeExitResult(ExitOwnerUnjoined)
		}
		return
	}
	select {
	case ack := <-request.ack:
		select {
		case <-c.ownerExited:
			if ack.Seq == request.seq && ack.Value == request.value && ack.Clean {
				c.finalizeExitResult(ExitCleanStop)
			} else {
				c.finalizeExitResult(ExitUncleanStop)
			}
		case <-deadline.C:
			c.finalizeExitResult(ExitOwnerUnjoined)
		}
	case <-deadline.C:
		c.finalizeExitResult(ExitOwnerUnjoined)
	}
}

// decodeIngestAck decodes the ingest acknowledgement strictly: exactly
// one JSON object and nothing after it. A response with trailing data
// or a second object is not a well-formed ACK and must not be treated
// as acceptance (F-N-05-77).
type ingestAck struct {
	Ack  bool
	Code string
}

func decodeIngestAck(body io.Reader) (ingestAck, bool) {
	var ack ingestAck
	decoder := json.NewDecoder(io.LimitReader(body, 16<<10))
	if decoder.Decode(&ack) != nil {
		return ack, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ack, false
	}
	return ack, true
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
	httpua.Apply(req)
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
	ack, ok := decodeIngestAck(resp.Body)
	if !ok {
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
	handle, ok := agentForensicBudget.reserveHandle(forensicBufferClass, forensicMarshalBufferCharge)
	if !ok {
		return false, false
	}

	r.MachineID, r.Token = c.machine, c.token
	body, err := json.Marshal(r)
	agentForensicBudget.commitHandle(handle)
	defer agentForensicBudget.releaseHandle(handle)
	if err != nil || len(body) > maxBody {
		return false, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	httpua.Apply(req)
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
	ack, ok := decodeIngestAck(resp.Body)
	if !ok {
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
