package diagnostics

/*
Forensic budget category ledger (16 MiB process-wide):

category             charge basis
forensicUsers        each user: p=10 HLL register arrays (5 x 1024 bytes),
                     SpaceSaving counter slice at capacity 64, user struct, map entry
                     at high-water capacity; user-map header/buckets also charged
forensicCounts       counts-only user struct plus map entry at high-water capacity,
                     overflow registry entry/map, shared map base/buckets
forensicOverflowUsers distinct degraded-user registry entries at high-water capacity
forensicSketch       per-user HLL/SpaceSaving backing structures and sidecar pointers
forensicSession      session sidecar struct plus map entry/header/bucket high-water
forensicQueue        both M1 and forensic reportQueue backing arrays at capacity;
                     growth reserves old plus new backing arrays; pending reports
                     include their encoded/struct and pending row charges
forensicBuffer       seal row buffer and JSON/marshal staging charges;
                     B09 persistence channels (persist-request, wake and
                     per-request ACK channels, charged cap x element size
                     at their construction points), the state snapshot and
                     JSON write buffer (use-point RESERVE/RELEASE), B10
                     growth/compaction/migration temporary space including
                     the state-file parse temporary map (use-point
                     RESERVE/RELEASE), and B11 fixed control state
                     including the stateLog lifecycle channel (charged at
                     construction in NewChannel)

The global ceiling remains ForensicMemoryBudget (16 MiB); class caps in
forensicBudgetCaps are advisory class partitions and never raise the ceiling.
*/

import (
	"sync"
	"unsafe"
)

const (
	ForensicMemoryBudget = 16 << 20

	forensicSketchBudget        = 7 << 20
	forensicCountsBudget        = 4 << 20
	forensicSessionBudget       = 1 << 20
	forensicQueueBudget         = 2 << 20
	forensicBufferBudget        = 2 << 20
	forensicMarshalBufferCharge = 2 * ForensicShardMaxBytes
	// Each map entry charge covers its key/value slot plus amortized bucket
	// storage. Full object and backing-array sizes are charged separately.
	forensicMapEntryCharge = 64
)

type forensicBudgetClass uint8

const (
	forensicSketchClass forensicBudgetClass = iota
	forensicCountsClass
	forensicSessionClass
	forensicQueueClass
	forensicBufferClass
	forensicBudgetClassCount
)

var forensicBudgetCaps = [forensicBudgetClassCount]int{
	forensicSketchBudget,
	forensicCountsBudget,
	forensicSessionBudget,
	forensicQueueBudget,
	forensicBufferBudget,
}

type ledgerRecord struct {
	id        uint64
	size      int
	allocated bool
}

type forensicBudgetLedger struct {
	mu          sync.Mutex
	nextID      uint64
	selfBacking [forensicBudgetClassCount]int
	used        [forensicBudgetClassCount]int
	reserved    [forensicBudgetClassCount]int
	records     [forensicBudgetClassCount][]ledgerRecord

	// Optional test hook. Runs with mu held while both backings are owned.
	recordMigrationHook func(class forensicBudgetClass, replacement []ledgerRecord)
}

var agentForensicBudget forensicBudgetLedger

// resetForTest is test-only isolation: it clears process-global ledger
// ownership between independently named acceptance tests. It is not used by
// production and must never be invoked while a runtime owner is live.
func (b *forensicBudgetLedger) resetForTest() {
	b.mu.Lock()
	b.used = [forensicBudgetClassCount]int{}
	b.reserved = [forensicBudgetClassCount]int{}
	b.nextID = 0
	b.selfBacking = [forensicBudgetClassCount]int{}
	b.records = [forensicBudgetClassCount][]ledgerRecord{}
	b.recordMigrationHook = nil
	b.mu.Unlock()
}

const ledgerRecordSize = int(unsafe.Sizeof(ledgerRecord{}))

func (b *forensicBudgetLedger) totalLocked() int {
	total := 0
	for class, used := range b.used {
		total += used + b.selfBacking[class]
	}
	return total
}

func (b *forensicBudgetLedger) growRecordsLocked(class forensicBudgetClass, capacity int) {
	old := b.records[class]
	b.selfBacking[class] += capacity * ledgerRecordSize
	records := make([]ledgerRecord, len(old), capacity)
	copy(records, old)
	if b.recordMigrationHook != nil {
		b.recordMigrationHook(class, records)
	}
	b.records[class] = records
	b.selfBacking[class] -= cap(old) * ledgerRecordSize
}

func (b *forensicBudgetLedger) reserveHandle(class forensicBudgetClass, size int) (uint64, bool) {
	if size <= 0 || class >= forensicBudgetClassCount {
		return 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	records := b.records[class]
	capacity := cap(records)
	newBacking := 0
	if len(records) == capacity {
		capacity = max(2*capacity, 16)
		newBacking = capacity * ledgerRecordSize
	}
	// B11 backing is covered by the global ceiling. Class partitions
	// continue to limit the payload charged to each class.
	if size > forensicBudgetCaps[class]-b.used[class] || size > ForensicMemoryBudget-b.totalLocked()-newBacking {
		return 0, false
	}
	if newBacking > 0 {
		b.growRecordsLocked(class, capacity)
		records = b.records[class]
	}
	// The low bits identify the class without retaining a separate index.
	b.nextID++
	id := b.nextID<<3 | uint64(class)
	records = records[:len(records)+1]
	records[len(records)-1] = ledgerRecord{id: id, size: size}
	b.records[class] = records
	b.used[class] += size
	b.reserved[class] += size
	return id, true
}

func (b *forensicBudgetLedger) lookupLocked(id uint64) (forensicBudgetClass, int) {
	class := forensicBudgetClass(id & 7)
	if id != 0 && class < forensicBudgetClassCount {
		records := b.records[class]
		for i := len(records) - 1; i >= 0; i-- {
			if records[i].id == id {
				return class, i
			}
		}
	}
	return class, -1
}

func (b *forensicBudgetLedger) commitHandle(id uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	class, i := b.lookupLocked(id)
	if i < 0 || b.records[class][i].allocated {
		return false
	}
	record := &b.records[class][i]
	record.allocated = true
	b.reserved[class] -= record.size
	return true
}

func (b *forensicBudgetLedger) abortHandle(id uint64) {
	b.settleHandle(id, false)
}

func (b *forensicBudgetLedger) releaseHandle(id uint64) {
	b.settleHandle(id, true)
}

func (b *forensicBudgetLedger) settleHandle(id uint64, allocated bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	class, i := b.lookupLocked(id)
	if i < 0 || b.records[class][i].allocated != allocated {
		panic("diagnostics: forensic memory handle absent or in wrong ownership state")
	}
	records := b.records[class]
	size := records[i].size
	b.used[class] -= size
	if !allocated {
		b.reserved[class] -= size
	}
	last := len(records) - 1
	records[i] = records[last]
	records[last] = ledgerRecord{}
	b.records[class] = records[:last]
}

func (b *forensicBudgetLedger) snapshot() (int, [forensicBudgetClassCount]int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalLocked(), b.used
}

func (b *forensicBudgetLedger) reservedSnapshot() (int, [forensicBudgetClassCount]int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	total := 0
	for _, n := range b.reserved {
		total += n
	}
	return total, b.reserved
}

// AuditMemory is an independent test-only reconciliation view.  It derives
// allocated and reserved bytes from public container state and never reads the
// ledger charge fields.
type AuditMemory struct {
	Allocated         [forensicBudgetClassCount]int
	LedgerSelfBacking int
	Reserved          [forensicBudgetClassCount]int
}

func (a AuditMemory) TotalAllocated() int {
	total := 0
	for _, n := range a.Allocated {
		total += n
	}
	return total
}

func (a AuditMemory) TotalReserved() int {
	total := 0
	for _, n := range a.Reserved {
		total += n
	}
	return total
}

func auditReportQueueMemory(q *reportQueue) int {
	if q == nil {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	cost := cap(q.items) * int(unsafe.Sizeof(queuedReport{}))
	for _, item := range q.items {
		if item.forensic != nil {
			// Recomputed from the actual report object (struct plus its
			// live Rows), never from the charge stored at enqueue time.
			cost += int(unsafe.Sizeof(ForensicReport{})) +
				len(item.forensic.Rows)*int(unsafe.Sizeof(ForensicRow{}))
		}
	}
	cost += q.nodes.Cost()
	cost += q.pos.Cost()
	cost += q.forensicNodeCounts.Cost()
	cost += cap(q.order) * int(unsafe.Sizeof(int(0)))
	cost += cap(q.scratchNodes) * int(unsafe.Sizeof(int(0)))
	cost += cap(q.scratchCounts) * int(unsafe.Sizeof(int(0)))
	cost += cap(q.scratchStale) * int(unsafe.Sizeof(int(0)))
	return cost
}

func auditCollectorMemory(c *Collector) int {
	costs := auditCollectorMemoryByClass(c)
	total := 0
	for _, cost := range costs {
		total += cost
	}
	return total
}

// auditCollectorMemoryByClass walks the collector's live containers
// without taking c.mu: callers must hold c.mu or otherwise guarantee the
// collector is quiesced (all current callers are tests).
func auditCollectorMemoryByClass(c *Collector) [forensicBudgetClassCount]int {
	var costs [forensicBudgetClassCount]int
	if c == nil {
		return costs
	}
	if c.forensicUsers != nil {
		costs[forensicSketchClass] += c.forensicUsers.Cost()
		c.forensicUsers.Range(func(_ int, u *forensicUserWindow) bool {
			costs[forensicSketchClass] += int(unsafe.Sizeof(*u))
			if u.top != nil {
				costs[forensicSketchClass] += int(unsafe.Sizeof(*u.top)) + cap(u.top.counters)*int(unsafe.Sizeof(ssCounter{}))
			}
			return true
		})
	}
	if c.forensicCounts != nil {
		costs[forensicCountsClass] += c.forensicCounts.Cost()
		c.forensicCounts.Range(func(_ int, u *forensicCountsOnlyUser) bool {
			costs[forensicCountsClass] += int(unsafe.Sizeof(*u))
			return true
		})
	}
	if c.forensicOverflowUsers != nil {
		costs[forensicCountsClass] += c.forensicOverflowUsers.Cost()
	}
	if c.forensicSessions != nil {
		costs[forensicSessionClass] += c.forensicSessions.Cost()
		c.forensicSessions.Range(func(_ *Session, s *forensicSessionState) bool {
			costs[forensicSessionClass] += int(unsafe.Sizeof(*s))
			return true
		})
	}
	for state := c.forensicRetiredSessions; state != nil; state = state.retiredNext {
		costs[forensicSessionClass] += int(unsafe.Sizeof(*state))
	}
	return costs
}

// auditLedgerBacking reads the actual record slices. Their backing is B11.
func auditLedgerBacking(l *forensicBudgetLedger) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return auditLedgerBackingLocked(l)
}

func auditLedgerBackingLocked(l *forensicBudgetLedger) int {
	total := 0
	for _, records := range l.records {
		total += cap(records) * int(unsafe.Sizeof(ledgerRecord{}))
	}
	return total
}

// AuditMemoryReconcile checks ledger total == allocated + reserved + self-backing.
func AuditMemoryReconcile(a AuditMemory, l *forensicBudgetLedger) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if auditLedgerBackingLocked(l) != a.LedgerSelfBacking ||
		l.totalLocked() != a.TotalAllocated()+a.TotalReserved()+a.LedgerSelfBacking {
		return false
	}
	for class, used := range l.used {
		if l.reserved[class] != a.Reserved[class] || used != a.Allocated[class]+a.Reserved[class] {
			return false
		}
	}
	return true
}
