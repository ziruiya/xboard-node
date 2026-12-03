# RD3-A2 receipt

Baseline `be223a4` on `review/log2-2a-20261201`. Batch RD-06/B11.

## Changed files

- `internal/diagnostics/forensic_budget.go` preflights the full replacement backing plus the incoming reservation against the global hard cap. It charges the replacement before allocation, then releases the old backing charge after installation. The steady-state charge is still the installed capacity times the record size. The existing class caps still bound class payload (`used[class]`), with B11 self-backing included in the global ledger total. An optional per-ledger hook reads the migration under the existing mutex. The backing audit shares its lock-held recount with the hook test.
- `internal/diagnostics/redesign_rd3_a2_test.go` adds T-RD3-BUD-A/B/C.
- `RD3-A2-RECEIPT.md` records the category sweep, fixtures and verification.

## Growth and charging sweep

| File and site | Conclusion |
| --- | --- |
| `forensic_budget.go` · `reserveHandle`, `growRecordsLocked` | Fixed. First allocation reserves the full initial backing. Later growth covers both arrays through installation. With spare capacity, reslicing creates no backing allocation. `settleHandle` reuses the retained backing. |
| `bounded_containers.go` · `newIntOpenTable`, `Set`, `Repack` | Constructors allocate four fixed arrays. `Set` reuses slots or fails at capacity. `Repack` allocates a complete replacement and delegates ownership charging to callers. No production call to integer-table `Repack` was found. |
| `bounded_containers.go` · `newSessionOpenTable`, `Set`, `Repack` | Same fixed-capacity behavior. The production `Repack` caller is the RD-05 compaction path below. |
| `forensic.go` · `installForensicSessionTable`, `addForensicSession` | Full backing charged on initial installation. At capacity insertion declines. Rollover compaction is a separate path. Each new sidecar has a separate object reservation. |
| `forensic.go` · `compactForensicSessions` | Already peak-charged. Verified RD-05 RESERVE full replacement → Repack and install → COMMIT → RELEASE old. Live sidecar charges stay in place. |
| `forensic.go` · `reserveForensicUserMapBase`, `reserveForensicCountsMapBase` (including `reserveForensicMapBase`), `reserveForensicOverflowMapBase` | Three separate first allocations each reserve the full fixed table. Sketch and counts object reservations add individual objects without replacing the table. The counts fallback keeps the existing sketch entry charged. |
| `forensic.go` · HLL registers and `NewSpaceSaving` / `SpaceSaving.Add` | Sketch reservation covers fixed registers and the full counter capacity. Counter appends stay within that capacity. |
| `forensic.go` · `SpaceSaving.Top`, `clockState` | Scratch slices allocated once at the source length. The append in `clockState` stays within that capacity. No net-growth charge. |
| `forensic.go` · `sampleClock` | The bounded history can reallocate on append before truncation. There is no net-growth reservation at this site. See observations below. |
| `forensic.go` · `forensicRowJSONSize`, `shardForensicRows` | Seal staging uses the caller's pre-reserved buffer. Per-row JSON sizing is temporary. The range list can outgrow its initial estimate when byte limits split shards early. Chunk-list capacity is set to the final range count and each row chunk is allocated at full length. No incremental reservation at these sites. |
| `channel.go` · `installTablesLocked`, `installAuxLocked` | Reserve full schedule table and auxiliary slice capacities before allocation. Coverage retries only install missing backing. |
| `channel.go` · `registerNodeLocked`, `push` order filtering, `fairEvictionIndexLocked`, `evictionIndexWithCandidate` | Order uses fixed table capacity and filtering reuses its array. Selector scratch is reserved for the queue limit plus the candidate. Selectors reuse it or fall back to scanning when unavailable. |
| `channel.go` · `push` position rebuild | Already peak-charged. Reserves the entire replacement table before rebuild, commits after installation, then releases the old charge. A failed reserve uses the existing table. |
| `channel.go` · `push` report append | M1 report backing can grow implicitly on append. It is shared baseline M1 storage, and this append has no LOG-2 net-growth reservation. |
| `channel.go` · `enqueueForensic` report append | Already peak-charged. Reserves the full replacement array, copies and installs, commits, then releases the old charge. At the queue cap it evicts or rejects before append. Separate reservations cover report contents and marshal staging. |
| `channel.go` · `NewChannel`, `Run`, per-request ACK, owner ACK | Persistence, wake, state log and ACK channels are fixed-capacity allocations. The charged construction paths reserve the full channel cost. Owner exit, startup completion and delivery-result channels are also fixed allocations with no resize. |
| `channel.go` · `writeForensicState`, `parseForensicStateFile`, state reads, report encoding | Snapshot and state parse have fixed use-point reservations. The parse map admits at most four fields. Forensic report encoding uses a fixed staging reservation. State-file reads, JSON internals and M1 encoding have no ledger net-growth calculation. |
| `channel.go` · `claimForensicOwner` | The runtime map can grow as owners are inserted. No net-growth reservation exists here. See observations below. |

## Fixture and test coverage

Each new test uses a fresh production ledger and real `reserveHandle` calls. Four classes are filled to their payload caps. Sixteen session reservations fill the initial record slice, with the last fixture reservation sizing global headroom. The fixtures model reserved payload, so there are no allocated payload objects or runtime owners. The audit builds reservations from the fixture inputs and recounts backing from live slices. Tests do not mutate global caps or seed internal ledger charges.

- T-RD3-BUD-A · `TestRD3_BUD_A_MigrationPeakRejectsWithoutMutation`. Net backing growth plus payload fits, while the full replacement does not. Checks the returned failure, record capacities, identities and contents, next ID, backing charges, used and reserved values, and independent reconciliation.
- T-RD3-BUD-B · `TestRD3_BUD_B_ReadsMigrationPeak`. The production hook reads actual `selfBacking` and ledger total after copying with both backings live. The audit recount includes both actual slices. Checks copy content, peak reconciliation and the hard cap, then reads the steady-state charge and reconciles again.
- T-RD3-BUD-C · `TestRD3_BUD_C_ExactMigrationHeadroomAdmits`. Available headroom equals the full replacement plus payload. Checks the real reservation, resulting length and capacity, and independent steady-state reconciliation.

## Out-of-scope observations

- Clock history append and the persistence-owner registry can allocate larger backing without an explicit migration reservation. There is no existing net-increment charge to correct at either site.
- Shard range growth and runtime JSON/state-read allocations use existing staging or allocation paths. This sweep classifies their charging form and does not establish the sufficiency of fixed staging charges.
- Fixed owner-exit, startup and delivery-result channel coverage is outside this migration fix. No additional code was changed for these observations.

## Self-test results

| Command | Result |
| --- | --- |
| `go vet ./internal/diagnostics/` | PASS |
| `go test -race -count=1 -run 'BUD\|RD3' ./internal/diagnostics/` | PASS (55.899s), including BUD-T1/T2/T3/T4, the prior record-growth hard-cap test and T-RD3-BUD-A/B/C |
| `go test -count=1 -run 'A02\|RecordGrowthHardCap\|RD3_BUD' ./internal/diagnostics/` | PASS (0.016s) |
| `go test -count=1 ./internal/diagnostics/` and `go test -count=1 -parallel=1 ./internal/diagnostics/` | Initial runs hit the default 10-minute timeout while executing `TestHLLR1BFinalAcceptanceMatrix`. |
| `GOFLAGS="-parallel=1 -timeout=30m" go test -v -count=1 ./internal/diagnostics/` | PASS (568.636s) with one test slot, including the HLL matrix, A02, BUD-T1/T2/T3/T4, T-RD3-BUD-A/B/C and the RD-05 compaction regressions. |
