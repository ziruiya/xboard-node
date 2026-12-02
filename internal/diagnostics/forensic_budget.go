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
forensicBuffer       seal row buffer and JSON/marshal staging charges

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

type forensicBudgetLedger struct {
	mu       sync.Mutex
	used     [forensicBudgetClassCount]int
	reserved [forensicBudgetClassCount]int
}

var agentForensicBudget forensicBudgetLedger

// resetForTest is test-only isolation: it clears process-global ledger
// ownership between independently named acceptance tests. It is not used by
// production and must never be invoked while a runtime owner is live.
func (b *forensicBudgetLedger) resetForTest() {
	b.mu.Lock()
	b.used = [forensicBudgetClassCount]int{}
	b.reserved = [forensicBudgetClassCount]int{}
	b.mu.Unlock()
}

func (b *forensicBudgetLedger) reserve(class forensicBudgetClass, size int) bool {
	if size <= 0 || class >= forensicBudgetClassCount {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	total := size
	for _, used := range b.used {
		total += used
	}
	if b.used[class]+size > forensicBudgetCaps[class] || total > ForensicMemoryBudget {
		return false
	}
	b.used[class] += size
	b.reserved[class] += size
	return true
}

func (b *forensicBudgetLedger) release(class forensicBudgetClass, size int) {
	if size <= 0 || class >= forensicBudgetClassCount {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if size > b.used[class] {
		panic("diagnostics: forensic memory budget underflow")
	}
	b.used[class] -= size
	if b.reserved[class] >= size {
		b.reserved[class] -= size
	}
}

// commit converts a reservation into allocated ownership.  It does not change
// the ledger occupancy; it only changes the audit category from reserved to
// allocated-and-owned.
func (b *forensicBudgetLedger) commit(class forensicBudgetClass, size int) bool {
	if size <= 0 || class >= forensicBudgetClassCount {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.reserved[class] < size {
		return false
	}
	b.reserved[class] -= size
	return true
}

func (b *forensicBudgetLedger) abort(class forensicBudgetClass, size int) {
	b.release(class, size)
}

// transfer changes ownership without changing ledger occupancy.
func (b *forensicBudgetLedger) transfer(class forensicBudgetClass, size int) {
	if size <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	// The object remains allocated; this hook is intentionally a consistency
	// marker for ownership transfer and must not add or remove charge.
}

// resize protects old+new capacity: the caller reserves the replacement
// before invoking resize, migrates live objects, and only then settles old.
func (b *forensicBudgetLedger) resize(class forensicBudgetClass, oldCharge, newCharge int) bool {
	if oldCharge < 0 || newCharge < 0 || class >= forensicBudgetClassCount {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if oldCharge > b.used[class] {
		return false
	}
	if newCharge > forensicBudgetCaps[class] {
		return false
	}
	total := newCharge
	for i, used := range b.used {
		if i == int(class) {
			total += used - oldCharge
		} else {
			total += used
		}
	}
	if total > ForensicMemoryBudget {
		return false
	}
	b.used[class] = b.used[class] - oldCharge + newCharge
	if b.reserved[class] >= newCharge {
		b.reserved[class] -= newCharge
	}
	return true
}

func (b *forensicBudgetLedger) replace(class forensicBudgetClass, oldAndTemporary, replacement int) bool {
	if oldAndTemporary < 0 || replacement <= 0 || class >= forensicBudgetClassCount {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if oldAndTemporary > b.used[class] {
		return false
	}
	b.used[class] -= oldAndTemporary
	total := replacement
	for _, used := range b.used {
		total += used
	}
	if replacement > forensicBudgetCaps[class] || total > ForensicMemoryBudget {
		b.used[class] += oldAndTemporary
		return false
	}
	b.used[class] += replacement
	if b.reserved[class] >= replacement {
		b.reserved[class] -= replacement
	}
	return true
}

func (b *forensicBudgetLedger) snapshot() (int, [forensicBudgetClassCount]int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	used := b.used
	total := 0
	for _, n := range used {
		total += n
	}
	return total, used
}

func (b *forensicBudgetLedger) reservedSnapshot() (int, [forensicBudgetClassCount]int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return func() int {
		total := 0
		for _, n := range b.reserved {
			total += n
		}
		return total
	}(), b.reserved
}

// AuditMemory is an independent test-only reconciliation view.  It derives
// allocated and reserved bytes from public container state and never reads the
// ledger charge fields.
type AuditMemory struct {
	Allocated [forensicBudgetClassCount]int
	Reserved  [forensicBudgetClassCount]int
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
			cost += item.budgetBytes
		}
	}
	cost += q.nodes.Cost()
	cost += q.pos.Cost()
	cost += q.forensicNodeCounts.Cost()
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

func auditCollectorMemoryByClass(c *Collector) [forensicBudgetClassCount]int {
	var costs [forensicBudgetClassCount]int
	if c == nil {
		return costs
	}
	if c.forensicUsers != nil {
		costs[forensicSketchClass] += c.forensicUsers.Cost()
		c.forensicUsers.Range(func(_ int, u *forensicUserWindow) bool {
			costs[forensicSketchClass] += forensicSketchCharge()
			return true
		})
	}
	if c.forensicCounts != nil {
		costs[forensicCountsClass] += c.forensicCounts.Cost()
		c.forensicCounts.Range(func(_ int, u *forensicCountsOnlyUser) bool {
			costs[forensicCountsClass] += forensicCountsCharge()
			return true
		})
	}
	if c.forensicOverflowUsers != nil {
		costs[forensicCountsClass] += c.forensicOverflowUsers.Cost()
	}
	if c.forensicSessions != nil {
		costs[forensicSessionClass] += c.forensicSessions.Cost()
		c.forensicSessions.Range(func(_ *Session, s *forensicSessionState) bool {
			costs[forensicSessionClass] += int(unsafe.Sizeof(forensicSessionState{}))
			return true
		})
	}
	return costs
}

func AuditMemoryReconcile(a AuditMemory, l *forensicBudgetLedger) bool {
	if l == nil {
		return false
	}
	ledgerTotal, _ := l.snapshot()
	reservedTotal, _ := l.reservedSnapshot()
	return ledgerTotal == a.TotalAllocated()+a.TotalReserved() &&
		reservedTotal == a.TotalReserved()
}
