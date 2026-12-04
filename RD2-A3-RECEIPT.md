# RD2-A3 Receipt

Usage tag: Xboard LOG2 RD2 A3 continuation

## Initial partial-diff audit

Before continuation, the uncommitted diff was audited against
`BRIEF-RD2-A3.md` and `BRIEF-RD2-A3-CONT.md`.

- Correctly implemented by the partial diff: the `ledgerRecord` gained an
  identity, handle reserve/commit/abort/release APIs replaced most size-based
  settle paths, `nextID`, `selfBacking`, and `growRecordsLocked` were introduced,
  and the main collector/channel/forensic call sites were migrated to handles.
  Several old test files were also migrated away from size-only charge APIs.
- Incomplete or wrong:
  - `snapshot()` incorrectly folds every ledger backing byte into
    `forensicBufferClass`; self-backing is backing-only and must not be counted
    as payload used or reserved by that class.
  - `AuditMemoryReconcile` does not independently compare `LedgerSelfBacking`
    with the actual `records` slice capacities.
  - The partial BUD-T1 property test is not yet a complete 10-seed-by-10000-step
    independent-audit implementation.
  - BUD-T2 does not yet meet the brief's 1 ms "every sample <= hard top"
    invariant and ending reconciliation robustly.
  - BUD-T3 has a partial category setup but needs complete B01-B11 actual-object
    accounting and failed-reserve pointer/table assertions.
  - `gatep_rd2_test.go` has only smoke and environment-gated 600 s entry points;
    the tail triple and OFF/ON comparison evidence are not yet bound to a final
    HEAD.
  - ACK ownership and final shutdown paths need call-site verification for all
    success, timeout, failure, DRAINING, and owner-unjoined branches.
  - The partial test rewrites removed substantial existing coverage and need
    targeted serial verification before completion.

## Ledger test premise decision

The brief's P-A3-2 model distinguishes live payload/allocated or reserved bytes
from ledger record backing. `LedgerSelfBacking` is charged by actual
`records[class]` slice capacity and is not folded into a payload class. Therefore,
legacy assertions that compare total ledger delta to payload-only charge, or
class payload to a combined payload plus backing quantity, are stale. The
wrong side is the old test premise; assertions must include the independent
actual backing delta and compare payload classes only to payload charge.

## Handle migration call-site list

- `forensic_budget.go`: `ledgerRecord.id`, `nextID`, `reserveHandle`,
  `commitHandle`, `abortHandle`, `releaseHandle`, and `growRecordsLocked`.
- `forensic.go`: collector session table and sidecar handles, sketch/count/overflow
  map-base and per-user handles, and user-to-counts migration ownership.
- `collector.go`: forensic buffer snapshot staging handle. The temporary
  snapshot is commit-on-use then release when the write completes.
- `channel.go`: report queue/items/tables/auxiliary scratch/node-map handles,
  channel control handles, ACK handles, state-write and parse temporaries,
  marshal staging buffers, pending/in-flight forensic reports, and seal buffers.
- Queue resize/compaction: reserve replacement backing, migrate, commit new,
  then release old; failures abort or retain old ownership according to the
  existing object state.
- Session migration: reserve new table, repack live sessions, commit new table,
  then release old table.
- Temporary state write, ACK/send marshal, and parse buffers are live only while
  the object is constructed or in use: reserve then commit while live and release
  on completion. Pure failed reservations are aborted and never become objects.

## Self-backing accounting

`ledger.totalLocked() = sum(payload used[class] + reserved[class] sharing
used[class] + selfBacking[class])`. `selfBacking[class]` is independently
recomputed as `cap(records[class]) * unsafe.Sizeof(ledgerRecord{})`. Record
slice growth uses `max(2*oldCap,16)` and reserve pre-checks the new backing
increment plus payload in both the class partition and 16 MiB global ceiling.
Failed growth reserve changes neither occupancy nor backing.

## ACK ownership timeline

The request creator reserves and commits the ACK channel and stores
`request.ackHandle`. Once `handleOwnerRequest` or the DRAINING discard path
sends the ACK, the owner releases that handle. The startup and final creator
paths release only on signal timeout/failure before owner delivery. A final
request delivered to the owner remains owner-owned; if the owner does not
join, the Run-side timeout conservatively retains the control charge until
`ownerExited` confirmation, as required for control-charge ownership.

## Verification

- `go build ./...`: PASS
- `go vet ./...`: PASS
- Named F4/F5/BUD/A02 target set: PASS
- BUD-T2 race-detector run: PASS
- `go test -count=1 ./internal/diagnostics`: PASS twice serially
- `go test -count=1 ./internal/kernel/singbox`: PASS
- `go test -count=1 ./...`: PASS; no additional failure set was present

## Gate-P numbers

| Mode | Opened | ReportedObserved | TailOpened | TailState | TailShards | Dropped | CPU one-core | Heap peak | Ledger peak | Load | Rate |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| OFF/600 s | 600000 | 0 | 285000 | ABANDONED | 0 | 0 | 5.0247296185 | 8134656 B | 1410720 B | 599.999926 s | 1000.000123 |
| ON/600 s | 600000 | 315000 | 285000 | ABANDONED | 0 | 0 | 5.5941141397 | 24084480 B | 9410416 B | 599.999842 s | 1000.000263 |

Tail triple for ON: `600000 opened == 315000 reported observed + 285000 tail opened`,
with `TailState=ABANDONED` and `TailShards=0`.

- CPU one-core increase: `0.56938452125 pp` by the harness's percent formula.
- Heap increase: `15949824 B`, below the `16777216 B` (16 MiB) limit.
- Ledger peaks remain below the 16 MiB hard cap; OFF peak `1410720 B`, ON peak
  `9410416 B`.
- Dropped total: `0` in both modes.

The 4-second tail smoke was also green:
`Opened=4000`, `ReportedObserved=1000`, `TailOpened=3000`,
`TailState=ABANDONED`, `TailShards=0`, `Dropped=0`.

## Final HEAD and tree

- Branch: `review/log2-2a-20261201`
- Implementation/test commit: `4be3c80`
- Worktree: final receipt commit follows as a separate documentation commit;
  unrelated pre-existing brief/log/reference files remain untracked and are
  intentionally not included in the task commits.
