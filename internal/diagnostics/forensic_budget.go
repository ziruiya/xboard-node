package diagnostics

import (
	"sync"
)

const (
	ForensicMemoryBudget = 16 << 20

	forensicSketchBudget        = 8 << 20
	forensicCountsBudget        = 3 << 20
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
