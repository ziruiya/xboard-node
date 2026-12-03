# LOG-2 RD3-A1 receipt

Implemented on `review/log2-2a-20261201` from baseline `f299bc5`.

## Changed files

| File | Change |
| --- | --- |
| `internal/diagnostics/channel.go` | Durable marker consumption and startup routing, in-flight producer accounting, and the final clean predicate |
| `internal/diagnostics/redesign_rd3_a1_test.go` | Seven RD3 persistence and lifecycle tests |
| `internal/diagnostics/redesign_a1_test.go` | Updated PERS-T2/T3/T4/T9 startup fixtures for marker-backed authorization |
| `internal/diagnostics/redesign_rd_rework_test.go` | Updated PERS-T8 authorization fixture and PERS-T9 rename-failure assertion |
| `RD3-A1-RECEIPT.md` | Implementation, producer sweep, and verification record |

## RD-01 marker consumption

- With an existing valid, corrupt, or unreadable lineage path, construction consumes a live marker before proceeding. Consumption renames the marker to `.consumed` and syncs its containing directory. Failure disables LOG-2. A present but unreadable lineage cannot authorize first initialization.
- Construction, explicit authorization, and the asynchronous startup goroutine in `Run` share `completeStartupDirtyMark`. First initialization rechecks the live marker after claiming the persistence owner, verifies the lineage path is still absent, and durably consumes the marker before calling `dirtyMarkForensic`. The dirty mark checks the consumed marker and rechecks the lineage path before submitting the write. ACTIVE requires the durable dirty ACK.
- A failed dirty write leaves the consumed marker in place. Startup resolved to DEGRADED_DISABLED cannot retry in `Run`. Calling `AuthorizeFirstInitialization()` without a path checks the default live marker in the state directory.

## RD-02 producer sweep

| Entry point or write site | Counted | Reason |
| --- | --- | --- |
| `Channel.dropForensic`, including the seal-side allocation-failure drop | Yes | Registers under the lifecycle lock when ACTIVE (or on an embedded channel without a lifecycle). Its deferred decrement spans the operation, and the watermark update rechecks freeze under `persistenceMu`. |
| `Channel.enqueueForensic`, including shard submissions from `Collector.sealForensic` | Yes | Registers after admission under `queueMu`, which also serializes shutdown's transition to DRAINING. Covers queue insertion, internal loss callbacks, and eviction for the shared M1 cap. |
| `Channel.observeForensicWindow` from `Collector.sealForensic` | Yes | Registers after admission under `queueMu`. Covers window advancement, schedule table allocation and node registration. |
| `Channel.enqueue` via `evictForensicForM1` | Yes, for admitted forensic eviction | Covers the M1 path that can evict forensic shards and record their loss. M1 enqueue still runs with forensic admission closed. |
| `reportQueue.enqueueForensic`, `reportQueue.evictOldestForensic`, and their `recordForensicDrop` callbacks | Via the admitting channel entry point | Synchronous child operations are covered by the parent count. |
| `Run` pop and expiry, delivery completion, and `shutdown` pending-shard and queue drains | No | These are delivery-owner settlement. They finish before final preparation, with asynchronous delivery joined or resolved by the existing timeout path. The settlement helper may record drops during draining. |
| `NewChannel` lineage loads and construction-failure drains | No | These run before producer admission and before final persistence can run. |
| `dirtyMarkForensic`, `persistSnapshot`, and `forensicWatermarkSnapshot` | No | Startup, persistence-owner bookkeeping, or snapshot reads. These paths do not produce queue entries or increment the live drop count. |

`prepareFinalPersist` requires DRAINING or PERSISTING. It samples the producer count under the watermark lock at the freeze point, and requests a clean write only when the count is zero, shards are terminal, and persistence is healthy. A nonzero count still permits final persistence with `clean_shutdown=false`. An admitted drop resuming after freeze cannot change the frozen sequence or value.

## Tests and fixtures

| Case | Test | Fixture and assertion |
| --- | --- | --- |
| T-RD3-PERS-A | `TestRD3_PERS_A_ConsumedBeforeWriteFailure` | Uses the existing state-write hook before the state-file rename. Observes that the marker has already moved, fails the write, joins the owner and reconstructs in the same directory. |
| T-RD3-PERS-B | `TestRD3_PERS_B_ExistingLineageNeutralizesLiveMarker` | Seeds a valid on-disk lineage and a live marker. Checks the retained value and advanced sequence, deletes the lineage, and reconstructs. Subtests also cover corrupt and unreadable lineage paths and failed leftover-marker consumption. |
| T-RD3-PERS-C | `TestRD3_PERS_C_NormalFirstInitialization` | Checks refusal without a marker, then supplies a live marker to the explicit authorization entry and asserts ACTIVE, dirty state, and the consumed marker. |
| T-RD3-PERS-D | `TestRD3_PERS_D_RenameFailureDisablesFirstInitialization` | A pre-existing directory at the rename destination makes the filesystem reject marker consumption. Asserts disabled startup and an absent lineage file. |
| T-RD3-LIFE-A | `TestRD3_LIFE_A_FinalPersistWithAdmittedDrop` | A test-only hook blocks a real drop immediately after admission. Cancels `Run`, checks the unclean runtime and disk results, then releases and joins the drop and verifies the frozen watermark. |
| T-RD3-LIFE-B | `TestRD3_LIFE_B_FinalPersistWithProducersJoined` | Completes a real drop before canceling `Run` and checks the clean exit result and the persisted drop. |
| T-RD3-LIFE-C | `TestRD3_LIFE_C_ConcurrentReportProducersAndShutdown` | Races real window observation and shard submission with cancellation. Expired shards eliminate network timing from settlement. Checks admission outcomes, evaluates set reconciliation, and checks lifecycle transition order. |

The restart fixtures join the previous channel in-process using the same directory. They exercise startup and persistence failure ordering. Directory fsync is a production operation, and the tests do not simulate hardware power loss. New tests drive production entry points and do not assign target lifecycle states or producer counts.

Existing regressions updated in this batch are `TestPERS_T2CleanRestartAndAbnormalMarker`, `TestPERS_T3AtomicStateRoundTrip`, `TestPERS_T4DirtyMarkFailureDegradesLog2`, `TestPERS_T9FirstInitializationAuthorization`, `TestRDRework_PERS_T8_ConcurrentLinearizationAndStaleRejection`, and `TestRDRework_PERS_T9_FirstInitThroughRunPath`.

## Self-test results

- `go vet ./internal/diagnostics/` passed.
- `go test -race -count=1 -run 'PERS|LIFE|RD3' ./internal/diagnostics/` passed in 6.639s, including PERS-T9/T10/T11 and LIFE-L2.
- `go test -race -count=25 -run 'RD3_LIFE' ./internal/diagnostics/` passed in 1.244s.
- `go test -count=1 ./internal/diagnostics/` passed in 488.979s, including the tests built only without the race detector.

## Out-of-scope observations

- `internal/kernel/singbox/conntracker_diag_test.go` calls no-argument authorization on a fresh directory with no marker. That fixture needs to provision the live marker to reach ACTIVE under the new rule. The kernel package was outside the test gates.
- `internal/machine/machine.go` documents marker consumption only when lineage state is absent. Construction now also consumes leftovers alongside an existing lineage. The startup and stop ordering in machine code was outside the batch scope.
- Collector-local preparation of a seal precedes channel observation and shard submission and has no channel producer token. Its channel mutations each pass through the counted entries above. A collector-wide join remains a responsibility of machine shutdown.
- `persistForensic` is a legacy uncalled helper with separate sequence mutation. The live persistence owner uses `persistSnapshot`.

## RD3-A1 kernel fixture fix

`TestTrackedCloseKeepsM1SetupFailureAndForensicReasonIndependent` now provisions the live first-initialization marker in its channel state directory before calling `diagnostics.NewChannel`. Construction consumes the marker and completes the startup dirty mark, so the explicit `AuthorizeFirstInitialization()` call was redundant and was removed.

- `go test -count=1 -run TestTrackedCloseKeepsM1SetupFailureAndForensicReasonIndependent ./internal/kernel/singbox/` passed in 1.256s.
- `go test -count=1 ./internal/kernel/singbox/` passed in 18.051s.
