package diagnostics

import (
	"slices"
	"testing"
	"unsafe"
)

const rd3A2Class = forensicSessionClass

// rd3A2Ledger builds a full record slice with the requested global headroom.
// The audit tracks fixture reservations from the inputs to reserveHandle.
func rd3A2Ledger(t *testing.T, headroom int) (*forensicBudgetLedger, AuditMemory) {
	t.Helper()
	l := new(forensicBudgetLedger)
	var audit AuditMemory
	reserve := func(class forensicBudgetClass, size int) {
		t.Helper()
		rd2A3Reserve(t, l, class, size)
		audit.Reserved[class] += size
	}
	for _, class := range []forensicBudgetClass{forensicSketchClass, forensicCountsClass, forensicQueueClass, forensicBufferClass} {
		reserve(class, forensicBudgetCaps[class])
	}
	for i := 0; i < 15; i++ {
		reserve(rd3A2Class, 1)
	}
	audit.LedgerSelfBacking = auditLedgerBacking(l)
	reserve(rd3A2Class, ForensicMemoryBudget-headroom-audit.TotalReserved()-audit.LedgerSelfBacking)
	rd3A2Reconcile(t, l, &audit)

	total, _ := l.snapshot()
	if remaining := ForensicMemoryBudget - total; remaining != headroom {
		t.Fatalf("fixture headroom = %d, want %d", remaining, headroom)
	}
	return l, audit
}

func rd3A2Reconcile(t *testing.T, l *forensicBudgetLedger, audit *AuditMemory) {
	t.Helper()
	audit.LedgerSelfBacking = auditLedgerBacking(l)
	total, _ := l.snapshot()
	if !AuditMemoryReconcile(*audit, l) || total > ForensicMemoryBudget {
		t.Fatalf("ledger total = %d, independent audit = %+v", total, audit)
	}
}

func TestRD3_BUD_A_MigrationPeakRejectsWithoutMutation(t *testing.T) {
	const payload = 1
	l, audit := rd3A2Ledger(t, 16*ledgerRecordSize+payload)
	beforeTotal, beforeUsed := l.snapshot()
	beforeReservedTotal, beforeReserved := l.reservedSnapshot()
	beforeBacking, beforeID := l.selfBacking, l.nextID
	beforeSlices := l.records
	var beforeRecords [forensicBudgetClassCount][]ledgerRecord
	for class, records := range beforeSlices {
		beforeRecords[class] = slices.Clone(records)
	}
	l.recordMigrationHook = func(forensicBudgetClass, []ledgerRecord) {
		t.Fatal("rejected reservation reached record migration")
	}

	if id, ok := l.reserveHandle(rd3A2Class, payload); ok || id != 0 {
		t.Fatalf("reservation with only net-growth headroom returned (%d, %t)", id, ok)
	}
	afterTotal, afterUsed := l.snapshot()
	afterReservedTotal, afterReserved := l.reservedSnapshot()
	if afterTotal != beforeTotal || afterUsed != beforeUsed ||
		afterReservedTotal != beforeReservedTotal || afterReserved != beforeReserved ||
		l.selfBacking != beforeBacking || l.nextID != beforeID {
		t.Fatal("rejected reservation changed ledger charges or next ID")
	}
	for class, records := range l.records {
		if cap(records) != cap(beforeSlices[class]) || unsafe.SliceData(records) != unsafe.SliceData(beforeSlices[class]) ||
			!slices.Equal(records, beforeRecords[class]) {
			t.Fatalf("rejected reservation changed records for class %d", class)
		}
	}
	rd3A2Reconcile(t, l, &audit)
}

func TestRD3_BUD_B_ReadsMigrationPeak(t *testing.T) {
	const payload = 1
	l, audit := rd3A2Ledger(t, 32*ledgerRecordSize+payload+1)
	calls := 0
	var replacementBacking int
	l.recordMigrationHook = func(class forensicBudgetClass, replacement []ledgerRecord) {
		calls++
		old := l.records[class]
		if class != rd3A2Class || cap(old) != 16 || cap(replacement) != 32 ||
			unsafe.SliceData(old) == unsafe.SliceData(replacement) || !slices.Equal(old, replacement) {
			t.Fatalf("unexpected migration for class %d, capacities %d → %d", class, cap(old), cap(replacement))
		}
		recordSize := int(unsafe.Sizeof(ledgerRecord{}))
		replacementBacking = cap(replacement) * recordSize
		peakAudit := audit
		peakAudit.LedgerSelfBacking = auditLedgerBackingLocked(l) + replacementBacking
		selfBacking, total := l.selfBacking[class], l.totalLocked()
		if selfBacking != cap(old)*recordSize+replacementBacking ||
			total != peakAudit.TotalAllocated()+peakAudit.TotalReserved()+peakAudit.LedgerSelfBacking ||
			total > ForensicMemoryBudget {
			t.Fatalf("migration self backing = %d, ledger total = %d, independent audit = %+v", selfBacking, total, peakAudit)
		}
	}
	rd2A3Reserve(t, l, rd3A2Class, payload)
	if calls != 1 || l.selfBacking[rd3A2Class] != replacementBacking {
		t.Fatalf("migration hook calls = %d, steady backing = %d, replacement backing = %d",
			calls, l.selfBacking[rd3A2Class], replacementBacking)
	}
	audit.Reserved[rd3A2Class] += payload
	rd3A2Reconcile(t, l, &audit)
}

func TestRD3_BUD_C_ExactMigrationHeadroomAdmits(t *testing.T) {
	const payload = 1
	l, audit := rd3A2Ledger(t, 32*ledgerRecordSize+payload)
	rd2A3Reserve(t, l, rd3A2Class, payload)
	if records := l.records[rd3A2Class]; len(records) != 17 || cap(records) != 32 {
		t.Fatalf("records len/cap = %d/%d, want 17/32", len(records), cap(records))
	}
	audit.Reserved[rd3A2Class] += payload
	rd3A2Reconcile(t, l, &audit)
}
