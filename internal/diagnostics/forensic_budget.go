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
	size      int
	allocated bool
}

type forensicBudgetLedger struct {
	mu       sync.Mutex
	used     [forensicBudgetClassCount]int
	reserved [forensicBudgetClassCount]int
	records  [forensicBudgetClassCount][]ledgerRecord
}

var agentForensicBudget forensicBudgetLedger

// resetForTest is test-only isolation: it clears process-global ledger
// ownership between independently named acceptance tests. It is not used by
// production and must never be invoked while a runtime owner is live.
func (b *forensicBudgetLedger) resetForTest() {
	b.mu.Lock()
	b.used = [forensicBudgetClassCount]int{}
	b.reserved = [forensicBudgetClassCount]int{}
	b.records = [forensicBudgetClassCount][]ledgerRecord{}
	b.mu.Unlock()
}

// compactRecordsLocked drops fully settled (zero-size) ownership records
// so the record list stays proportional to live ownership, not history.
func (b *forensicBudgetLedger) compactRecordsLocked(class forensicBudgetClass) {
	records := b.records[class]
	kept := records[:0]
	for _, record := range records {
		if record.size > 0 {
			kept = append(kept, record)
		}
	}
	b.records[class] = kept
}

func (b *forensicBudgetLedger) totalLocked() int {
	total := 0
	for _, used := range b.used {
		total += used
	}
	return total
}

func (b *forensicBudgetLedger) reserve(class forensicBudgetClass, size int) bool {
	if size <= 0 || class >= forensicBudgetClassCount {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used[class]+size > forensicBudgetCaps[class] || b.totalLocked()+size > ForensicMemoryBudget {
		return false
	}
	b.used[class] += size
	b.reserved[class] += size
	b.records[class] = append(b.records[class], ledgerRecord{size: size})
	return true
}

// closeRecordsLocked settles amount against ownership records. Allocated
// records are settled first when preferAllocated is set; a partial settle
// splits the record so the remainder keeps its exact ownership state.
func (b *forensicBudgetLedger) closeRecordsLocked(class forensicBudgetClass, amount int, preferAllocated bool) bool {
	records := b.records[class]
	// Phase 1: an exact-size ownership record is the strongest identity
	// match (reservations are bound to concrete objects by size+state).
	// Prefer the requested state among exact matches: releasing an
	// allocated object A must never consume another object's still-open
	// reservation R of the same size, and releasing an uncommitted
	// reserve pair must settle its own record, not an allocated one.
	for _, wantAllocated := range []bool{preferAllocated, !preferAllocated} {
		for i := range records {
			if records[i].allocated == wantAllocated && records[i].size == amount {
				records[i].size = 0
				if !wantAllocated {
					b.reserved[class] -= amount
				}
				b.records[class] = records
				return true
			}
		}
	}
	// Phase 2: aggregate settle across records, preferred state first.
	remaining := amount
	settle := func(wantAllocated bool) {
		for i := 0; i < len(records) && remaining > 0; i++ {
			if records[i].allocated != wantAllocated || records[i].size == 0 {
				continue
			}
			take := min(records[i].size, remaining)
			records[i].size -= take
			remaining -= take
			if !wantAllocated {
				b.reserved[class] -= take
			}
		}
	}
	if preferAllocated {
		settle(true)
		settle(false)
	} else {
		settle(false)
		settle(true)
	}
	b.records[class] = records
	return remaining == 0
}

func (b *forensicBudgetLedger) closeAmountLocked(class forensicBudgetClass, amount int, wantAllocated bool) bool {
	remaining := amount
	records := b.records[class]
	for i := 0; i < len(records) && remaining > 0; i++ {
		if records[i].allocated != wantAllocated || records[i].size == 0 {
			continue
		}
		take := min(records[i].size, remaining)
		records[i].size -= take
		remaining -= take
		if !wantAllocated {
			b.reserved[class] -= take
		}
	}
	b.records[class] = records
	return remaining == 0
}

// commitAmountLocked marks exactly amount of reserved records allocated.
func (b *forensicBudgetLedger) commitAmountLocked(class forensicBudgetClass, amount int) bool {
	remaining := amount
	records := b.records[class]
	for i := 0; i < len(records) && remaining > 0; i++ {
		if records[i].allocated || records[i].size == 0 {
			continue
		}
		take := min(records[i].size, remaining)
		if take == records[i].size {
			records[i].allocated = true
		} else {
			records[i].size -= take
			records = append(records, ledgerRecord{size: take, allocated: true})
		}
		remaining -= take
	}
	if remaining != 0 {
		return false
	}
	b.records[class] = records
	b.reserved[class] -= amount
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
	// RELEASE settles allocated ownership first: releasing object A must
	// never consume the still-open reservation R of another object.
	if !b.closeRecordsLocked(class, size, true) {
		panic("diagnostics: forensic memory budget record mismatch on release")
	}
	b.used[class] -= size
	b.compactRecordsLocked(class)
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
	remaining := size
	records := b.records[class]
	for i := 0; i < len(records) && remaining > 0; i++ {
		if records[i].allocated || records[i].size == 0 {
			continue
		}
		take := min(records[i].size, remaining)
		if take == records[i].size {
			records[i].allocated = true
		} else {
			records[i].size -= take
			records = append(records, ledgerRecord{size: take, allocated: true})
		}
		remaining -= take
	}
	b.records[class] = records
	b.reserved[class] -= size
	b.compactRecordsLocked(class)
	return true
}

// abort returns an uncommitted reservation: it settles reserved records
// first and never touches allocated ownership.
func (b *forensicBudgetLedger) abort(class forensicBudgetClass, size int) {
	if size <= 0 || class >= forensicBudgetClassCount {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if size > b.used[class] {
		panic("diagnostics: forensic memory budget underflow")
	}
	if !b.closeRecordsLocked(class, size, false) {
		panic("diagnostics: forensic memory budget record mismatch on abort")
	}
	b.used[class] -= size
	b.compactRecordsLocked(class)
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
	total := b.totalLocked() - oldCharge + newCharge
	if total > ForensicMemoryBudget {
		return false
	}
	if oldCharge > 0 {
		b.closeRecordsLocked(class, oldCharge, true)
		b.used[class] -= oldCharge
	}
	if newCharge > 0 {
		b.used[class] += newCharge
		b.records[class] = append(b.records[class], ledgerRecord{size: newCharge, allocated: true})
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
	oldCharge := oldAndTemporary - replacement
	if oldCharge < 0 {
		return false
	}
	total := b.totalLocked() - oldCharge
	if replacement > forensicBudgetCaps[class] || total > ForensicMemoryBudget {
		return false
	}
	// The temporary reservation (replacement) becomes the allocated new
	// backing; the old backing (oldCharge) is settled as allocated.
	if !b.commitAmountLocked(class, replacement) {
		return false
	}
	if oldCharge > 0 {
		if !b.closeAmountLocked(class, oldCharge, true) {
			return false
		}
		b.used[class] -= oldCharge
	}
	return true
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
