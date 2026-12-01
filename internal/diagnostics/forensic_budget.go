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
	mu   sync.Mutex
	used [forensicBudgetClassCount]int
}

var agentForensicBudget forensicBudgetLedger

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
