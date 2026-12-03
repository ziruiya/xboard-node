# LOG-2 RD5-M01R receipt

Branch `review/log2-2a-20261201`, baseline `0a55861`, baseline tree `19e14520`. Scope is RD-01 M-01-R1 and M-01-R2.

## Changed files

| Path | Change |
| --- | --- |
| `internal/diagnostics/channel.go` | Atomically replace the residual marker with VOID after both prior layers fail. Confirm durability of existing tombstones. |
| `internal/diagnostics/redesign_rd5_test.go` | Add T-RD5-PERS-G, H, and I. |
| `RD5-RECEIPT.md` | Record implementation, sweep, fault model, fixtures, and evidence. |
| `rd5-logs/` | Preserve complete output from each required gate. |

The frozen REDESIGN-SPEC, forensic state schema, panel, `machine.go`, and RD-02 through RD-07 are unchanged. Existing tests and assertions are unchanged.

## Implementation

- **M-01-R1 (P0).** After both tombstone and consumption errors, create `marker + ".voidtmp"`, write the exact bytes `VOID`, sync and close the file, atomically rename it over the live marker, then sync the parent directory. The temp open includes `O_EXCL` so a preexisting symbolic or hard link at that path cannot redirect truncation to the live inode. An error before rename completes triggers best-effort temp removal. The live bytes are untouched before rename. The three-layer sequence, returned consumption error, and constructor degradation behavior are preserved.
- **M-01-R2 (P1).** On `EEXIST`, open the existing `.spent` with `os.Open`, call `Stat`, require a regular file, sync the file, then sync the parent directory. Failures propagate to the caller. The exclusive new-tombstone create, write, and sync path is unchanged.

## Marker-write category sweep

Reviewed repository references to the literal marker name, `FirstInitMarkerName`, `firstInitMarkerPath`, and the three sidecar suffixes against write-mode opens, file creation, `os.WriteFile`, and rename destinations.

| Category | Sites and result |
| --- | --- |
| Production live-marker write-mode open or `O_TRUNC` | The baseline in-place open in `voidResidualFirstInitMarker` was removed. `replaceFirstInitMarkerWithVoid` opens only `.voidtmp` for writing. |
| Production live-marker `os.WriteFile` or direct creation | No sites. The deployment provisions the original marker. |
| Production rename destination at the live path | `replaceFirstInitMarkerWithVoid` is the sole production writer of live marker content. It renames the complete, synced, closed temp over the marker. |
| Production `.spent` write | `writeFirstInitMarkerSpent` retains the existing exclusive create and reason write. Its existing-file branch adds read-only open, validation and sync. |
| Production `.consumed` write | `consumeFirstInitMarker` retains the same rename from live to `.consumed` and directory sync. Residual disposal and authorized first initialization retain their calls to it. |
| Marker reads and adjacent renames | `NewChannel`, `firstInitMarkerAuthorizes`, `checkFirstInitMarkerConsumed`, explicit authorization and the machine precheck perform lookups or reads. The forensic and M1 persistence renames target their own state files. |
| Diagnostics fixture writes | `redesign_a1_test.go` PERS-T4/T9, `redesign_rd2_a1_test.go` shared active-channel fixture, `redesign_rd3_a1_test.go` PERS-A/B/C/D, `redesign_rd_rework_test.go` PERS-T8/T9, `redesign_rd4_test.go` PERS-E/F, and new PERS-G/H/I use the test-only `rd2Write` helper for marker inputs. PERS-F and I-1 also prewrite a tombstone. Directory collisions are test fixtures. |
| Kernel fixture write | `internal/kernel/singbox/conntracker_diag_test.go` provisions a live marker using `os.WriteFile` inside its test directory. |

## Fault model

The void path writes through exclusive creation, atomic consumption rename, or atomic replacement with a fully written and file-synced temp. In this interruption model each step preserves or reduces authorization relative to entry. In particular, interruption cannot truncate a live marker into a legally authorizing empty file.

Once any layer durably completes, voiding survives restart. Completion means a synced tombstone and parent directory, marker consumption with directory sync, or atomic VOID replacement with directory sync.

If the directory medium is wholly unwritable and all three layers fail, software cannot leave evidence across restart. The process guarantees only `DEGRADED_DISABLED` in that case. The trusted recovery boundary is the deployment manual's controlled cleanup and reissuance path, limited to an explicitly authorized fresh deployment. Ordinary fault recovery does not automatically clear tombstones or consumption records under D-新1. Whether this boundary meets the frozen contract is reserved for the requested adjudication.

## Tests and fixtures

| Case | Test | Evidence |
| --- | --- | --- |
| T-RD5-PERS-G | `TestRD5_PERS_G_AtomicVoidSurvivesRestart` | Directories occupy both sidecar paths. Construction degrades, leaves the exact lineage bytes intact, publishes exactly `VOID`, and leaves no temp. A second constructor in the same directory, after removing lineage and both collision directories, rejects authorization before and after the explicit call, leaves state absent, and reaches `DEGRADED_DISABLED` through `Run`. Both sidecars stay absent, isolating the VOID content as the veto. |
| T-RD5-PERS-H | `TestRD5_PERS_H_VoidTempOpenFailurePreservesLiveMarker` | Adds a directory at `.voidtmp` to the same two collisions. Construction degrades and preserves the exact `authorization` bytes. |
| T-RD5-PERS-I | `TestRD5_PERS_I_SpentMarkerDurability` | I-1 confirms a prewritten regular tombstone and verifies the live-marker gate rejects authorization. I-2 rejects a directory at the tombstone path. I-3 creates a nonempty tombstone and confirms it on the second call. |

G and H seed the exact PERS-E lineage fixture and use production `NewChannel` via the shared test helper. G uses the production authorization and initialization APIs and `Run`. All collisions use real directories in temporary test directories. The tests neither replace either production helper nor assign `firstLineageAuth`. Restart is modeled with two channel instances and persisted files. The fixtures exercise filesystem failures and do not emulate a physical power loss.

## Out-of-scope observations

- The fixed temp pathname follows the brief's startup interruption model. Simultaneous independent void writers against the same directory, or external changes to artifacts during startup, are outside the exercised model.
- The existing machine comment describes marker consumption when lineage is absent. The constructor also disposes of residual markers alongside existing lineage.

## Self-test results

All four gates used `GOFLAGS=-p=1`, `GOMAXPROCS=4`, and `nice -n 10`. Log paths are relative to the repository root.

| Gate | Result | Complete log |
| --- | --- | --- |
| `go vet ./internal/diagnostics/` | PASS, exit 0 with no diagnostics | [vet.log](rd5-logs/vet.log) |
| `go test -race -count=1 -v -run 'PERS\|LIFE\|RD3\|RD4\|RD5' ./internal/diagnostics/` | PASS, exit 0 in 7.650s | [race-focused.log](rd5-logs/race-focused.log) |
| `go test -count=2 -v -run 'PERS\|LIFE' ./internal/diagnostics/` | PASS in both iterations, exit 0 in 11.801s | [pers-life-count2.log](rd5-logs/pers-life-count2.log) |
| `go test -count=1 -timeout=30m -parallel=1 -v ./internal/diagnostics/` | PASS, exit 0 in 666.416s | [diagnostics-full.log](rd5-logs/diagnostics-full.log) |

The focused race run and both repeated iterations passed RD3-PERS-A/B/C/D, RD4-PERS-E/F, RD5-PERS-G/H/I, and PERS-T9/T10 with the existing assertions intact.

Before this implementation, the read-only attempt could not create `rd5-logs/` or the Go build working directory under `/tmp`. Go stopped before vetting and no test assertions ran. The original `rd5-codex.log.readonly-attempt` remains in the workspace with its full transcript. The complete Go error is also preserved here. [vet-initial-readonly.log](rd5-logs/vet-initial-readonly.log)

All four gates passed on their first execution against the RD5 implementation. The preserved read-only setup error above is the only earlier failed invocation.
