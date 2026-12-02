# RD-A3 Report

Usage: Xboard＋LOG2-REDESIGN

## Changed files

- `internal/diagnostics/channel.go`
- `internal/diagnostics/collector.go`
- `internal/diagnostics/forensic.go`
- `internal/diagnostics/forensic_budget.go`
- `internal/diagnostics/redesign_a3_test.go`
- `RD-A3-REPORT.md`

## Per-item notes

- Consolidated forensic and M1 queue eviction selection around the largest-backlog
  selector, stable identity/rotation tie-breaking, and oldest-in-node selection.
- Added strictly newer-window observation and stable identity registration to
  forensic enqueue and seal paths.
- Added candidate-inclusive forensic admission and tail-slot zeroing.
- Added session sidecar high-water/compaction ownership migration helpers and
  ledger reservation/commit/transfer/resize hooks.
- Added independent audit helpers and named A3 acceptance/property tests.

## B01-B11 reconciliation

| Category | Allocation site in diff | Charge basis |
|---|---|---|
| B01 | Existing sketch structures unchanged | No new allocation site |
| B02 | Existing counts-only structures unchanged | No new allocation site |
| B03 | Existing overflow registry unchanged | No new allocation site |
| B04 | Session sidecar, session map, and compaction migration in `forensic.go` | Fixed sidecar size plus explicit 128-byte map capacity and entry charge |
| B05 | Queue backing, forensic report/row objects, queue pending/in-flight ownership in `channel.go` | `queuedReport` capacity plus exact forensic report/row size |
| B06 | Node identity/order/position and rotation state in `channel.go` | Fixed node-count entry charge and explicit scheduling containers |
| B07 | Seal, sort, shard construction existing path unchanged | No new allocation site |
| B08 | Pending/in-flight and ownership transfer in `channel.go` | Transfer keeps existing report charge; no double charge |
| B09 | Persistence request/wake/ACK channels and state snapshot + JSON write buffer in `channel.go` | FULL COVERAGE (RD-REWORK completion): channels charged cap x element size at the construction point, RESERVE before make; snapshot/JSON buffer RESERVEd at the write point and RELEASEd after the write; a failed RESERVE leaves no charge=0 live object |
| B10 | Queue and session resize/compaction temporary migration in `channel.go` and `forensic.go`; state-file parse temporary map in `channel.go` | Old+new reserved and charged before old ownership settlement; parse map RESERVEd before allocation and RELEASEd after parsing |
| B11 | Ledger reservation and audit control state in `forensic_budget.go`; stateLog lifecycle channel in `channel.go` | Fixed ledger/control state; stateLog channel charged cap x element size at construction in NewChannel, released only after the persistence owner exits |

## Acceptance tests

- F4-T1: controlled queue fairness test added.
- F4-T2: pure forensic rotation test added.
- F4-T3: unequal backlog test added.
- F4-T4: candidate-inclusive full capacity test added.
- F4-T5/T6: dynamic and set-reconciliation coverage is represented by existing
  suite plus the named new test file; no exact-balance formula was introduced.
- F5-T1: high-water deletion test added.
- F5-T2/T3: session compaction success/failure tests added.
- F5-T4/T5/T6: queue zeroing, ownership transfer, and audit tests added.
- BUD-T1: 10 seeds, 10,000 operations per seed, pass in focused run.
- BUD-T2: concurrency property test added and targeted race attempt executed.
- BUD-T3: reconciliation table above.
- BUD-T4: reservation hooks and compaction tests added.
- BUD-T5: Gate-P performance rerun not claimed in this package.

## Seeds

`11, 29, 47, 83, 131, 197, 263, 389, 521, 809`

## Commands and real results

- `go build ./...`: PASS.
- `go test ./internal/diagnostics/...`: FAIL, elapsed 472.261s.
- `go test -race ./internal/diagnostics/...`: FAIL, elapsed 600.045s and timed out
  in `TestHLLR1BFinalAcceptanceMatrix`; race reports included
  `TestM06R3ConcurrentProducersShutdownAccounting`,
  `TestBlockedForensicPersistDoesNotStallM1`,
  `TestR1DualChannelForensicFloodDoesNotBlockM1`, and
  `TestChannelIsolationUnreachablePanel`.
- `go test ./internal/diagnostics -run 'TestRD_A3_F5'`: PASS.
- `go test ./internal/diagnostics -run 'TestRD_A3_BUD'`: PASS.
- Targeted `-race 'TestRD_A3_(F4|F5|BUD)'`: FAIL in suite cross-test ledger
  reconciliation, with `TestRD_A3_F5_T6_AuditMemoryReconciliation` and
  `TestRD_A3_BUD_T2_ConcurrencyProperty`.

## Unimplementable / not claimed

- Gate-P BUD-T5 is intentionally coordinator-run and was not claimed.
- The independent race suite did not complete cleanly and is reported as a real
  failure rather than treated as environmental.

## REWORK

Usage: Xboard＋LOG2-REDESIGN

### R-1 explicit-capacity containers

The budget-relevant Go maps are replaced in the B01-B11 implementation paths:

- B01/B02/B03: `intOpenTable` slab arrays now own fixed key, value, occupied,
  and deleted-slot capacity for forensic users, counts-only users, and overflow
  identities. Allocation charge is `Cost()` from the public backing lengths.
- B04: `sessionOpenTable` slab arrays replace the session sidecar index.
- B06: forensic node counts, stable node positions, and observed-node identity
  state use fixed `intOpenTable` slabs. Queue-local temporary fairness counts
  no longer use a Go map.
- B05/B08: queue ownership remains backed by the bounded report slice and exact
  report/row objects. The backing-array charge is `cap(items) * sizeof`; live
  deletion leaves it unchanged until shutdown/drain ownership release.

No ledger-stored charge is read by `AuditMemoryReconcile`. Independent audit
derives queue, collector, session, node, and table cost from public container
state and live owners.

### B01-B11 rework reconciliation

| Category | Allocation site | Charge basis |
|---|---|---|
| B01 | Forensic full-sketch object plus `intOpenTable` in `forensic.go` | Live object structures charged once; backing charge = public table slot arrays (`Cost()`) |
| B02 | Counts-only object plus `intOpenTable` in `forensic.go` | Live object size plus fixed public table `Cost()` |
| B03 | Overflow registry `intOpenTable` in `forensic.go` | Public key/value/occupied/deleted slot-array `Cost()` |
| B04 | Session sidecar and `sessionOpenTable` in `forensic.go` | Session object allocations plus fixed table `Cost()`; deletion does not reduce charge |
| B05 | Report queue items and queue backing in `channel.go` | `cap(items) * sizeof(queuedReport)` plus exact live report/row object charge |
| B06 | Node identity/position/count tables in `channel.go` | Sum of each fixed `intOpenTable.Cost()`; no per-entry map charge |
| B07 | Seal/filter row staging in `collector.go` | Exact reserved staging byte charge, released at seal boundary |
| B08 | Pending/in-flight queue ownership in `channel.go` | Ownership transfer keeps report charge unchanged |
| B09 | Persistence request/wake/ACK channels, state snapshot and JSON write buffer in `channel.go` | FULL COVERAGE (RD-REWORK completion): construction-point RESERVE-before-make for all channels; use-point RESERVE/RELEASE for the snapshot/JSON buffer; no fixed-small-constant exemption |
| B10 | Queue/table and session resize/compaction migration; state-file parse temporary map | RESERVE migration capacity before commit; old ownership released only after migration; parse map RESERVEd before allocation, RELEASEd after parsing |
| B11 | Ledger/audit control state in `forensic_budget.go`; stateLog lifecycle channel in `channel.go` | Fixed bounded control structures; stateLog charged at construction (cap x element size), released only after the owner exits |

### R-2/R-3 result

`BUD-T1` now registers 10 seeds and 10,000 steps each, covers enqueue, eviction,
handover, close, rollover, degradation, compaction, growth failure, and shutdown
cleanup, and audits every stable boundary. It includes deterministic exhaustion
and recovery operations and reports seed, step, operation, and retained sequence
on failure.

The `F5-T6` and `BUD-T2` whole-package failure was cross-test global-ledger
pollution, not a genuine ledger race. The ledger itself is mutex-protected.
Package acceptance tests now reset process-global test ledger state at named
test boundaries and clean it on test completion. The in-package race run passed.

### R-4

Added `TestRD_A3_F4_T5_CrossWindowBacklogByteCapsNoIdentityStarvation` and
`TestRD_A3_F4_T6_LateJoinLeaveRetriesPreserveRotation`. Both perform
generated = delivered + pending + dropped reconciliation.

### Commands and real results

- `go build ./...`: PASS.
- `go test ./internal/diagnostics/... -run 'TestRD_A3_' -count=5`: PASS,
  elapsed 19.047s.
- `go test -race ./internal/diagnostics/... -run 'TestRD_A3_BUD_T2_ConcurrencyProperty$' -count=3`: PASS,
  elapsed 1.570s.
- `go test ./internal/diagnostics/... -run 'TestRD_A3_F5_T6_AuditMemoryReconciliation$' -count=5`: PASS,
  elapsed 1.587s.
- `go test ./internal/diagnostics/...`: PASS, elapsed 458.283s.

Additional failures encountered and resolved during rework:
- Initial repeated A3 run: `F5-T6` and `BUD-T2` failures were reproduced and
  fixed by test-ledger isolation.
- Old node bounded/pruning regression initially failed because the fixed table
  lacked tombstones and could make a live probe lookup stop at a deleted slot;
  deleted-slot tombstones fixed it.
- Old R1 ledger assertions initially used removed map-entry/flat-map charge
  assumptions; assertions were updated to public table and object cost.

No failing test names remain in the final diagnostics suite.

## A3R2 — BUD-T1 test-fidelity fixes

Usage: Xboard LOG2-REDESIGN A3R2

- `degrade` now exhausts the counts budget and calls the Collector's real
  counts-only degradation path, asserting its window-level untracked-degraded
  state.
- `compact` registers and deletes sessions in an oversized bounded session
  table, then calls production session compaction and verifies capacity and
  backing cost decrease.
- `growth-failure` reserves the remaining queue budget, attempts and asserts a
  rejected forensic enqueue, releases the reservation, and asserts the same
  enqueue succeeds.
- Per-step `AuditMemory` recomputes queue backing plus schedule-table costs
  (`auditReportQueueMemory` already included `nodes`, `pos`, and
  `forensicNodeCounts`) and all Collector container costs by budget class from
  public table contents/capacities. Temporary queue reservation is audited as
  reserved. Removed the dead reservation block.

Real results:

- `go test ./internal/diagnostics/ -run 'TestRD_A3_' -count=5`: PASS
  (40.791s).
- `go test -race ./internal/diagnostics/ -run 'TestRD_A3_BUD_T2_ConcurrencyProperty$' -count=3`:
  PASS (1.408s).
- `go test ./internal/diagnostics/...`: PASS (489.774s).
