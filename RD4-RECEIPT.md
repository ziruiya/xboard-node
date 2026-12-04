# LOG-2 RD4-M01 receipt

Branch `review/log2-2a-20261201`, baseline `0bc38c3`, baseline tree `e2d4e469`.

## Changed files

| Path | Change |
| --- | --- |
| `internal/diagnostics/channel.go` | Persist the residual-marker tombstone, keep the rename and VOID fallbacks, and apply the live and post-consumption gates. |
| `internal/diagnostics/redesign_rd4_test.go` | Add T-RD4-PERS-E and T-RD4-PERS-F. |
| `RD4-RECEIPT.md` | Record integration, reference sweep, fixtures, and evidence. |
| `rd4-logs/*.log` | Preserve complete stdout and stderr for the self-test gates, including the initial failed and interrupted runs. |

## Gate integration by checkpoint

| Checkpoint | Required evidence | Result |
| --- | --- | --- |
| Construction with valid, corrupt, or unreadable lineage and a live marker | Detect the live directory entry with `Lstat`. Attempt exclusive creation of `.spent`, write the reason, sync the file, and sync the parent directory before attempting consumption. | An existing `.spent` counts as voided. Rename still runs if tombstone persistence fails. A consumption error preserves DEGRADED_DISABLED. |
| Residual marker when tombstone persistence and consumption both return errors | Open the remaining live file for truncation, write the exact bytes `VOID`, and attempt file sync. | Best-effort fallback. Startup remains DEGRADED_DISABLED. |
| Construction without lineage | Require both sidecars absent and readable live content other than exact `VOID` before setting `firstLineageAuth`. | A live entry with an occupied `.consumed` target preserves the existing owner startup and immediate DEGRADED_DISABLED posture without granting authorization. With `.spent` alone, startup remains in non-admitting INIT until `Run` resolves it to DEGRADED_DISABLED. |
| Explicit `AuthorizeFirstInitialization` | Preserve the INIT, lineage-absence, and canonical-path checks. Apply the same live gate before setting authorization. | Rejected markers leave authorization unset. |
| `completeStartupDirtyMark` | Reapply the live gate after owner acquisition. Require the lineage path still absent, then rename the live marker and sync the directory. | Failure disables startup before dispatching a write. |
| `dirtyMarkForensic` | For first initialization, require `.spent` absent, `.consumed` present, and the lineage path absent before dispatch. | Normal consumption permits the zero dirty write. A tombstone vetoes it even if `.consumed` is also present. ACTIVE still requires the durable dirty acknowledgement. |
| `InitializeBrandNewLineage` | Require an already authorized channel with no prior lineage. In INIT recheck live eligibility. In ACTIVE require the post-consumption evidence. | Pending and completed authorization are reported from their respective gates. |

Sidecar absence uses `Lstat` and treats only ENOENT as absence. The live-content comparison is exact. Empty content and arbitrary non-VOID content remain eligible. The tombstone is a sidecar, and the forensic state file schema and frozen REDESIGN-SPEC are unchanged.

## Full reference-point sweep

Swept tracked source and documentation, plus the new test file, for `FirstInitMarkerName`, the literal marker filename, `firstInitMarkerPath`, `firstLineageAuth`, `.consumed`, and the associated startup and persistence calls.

| Reference | Coverage or reason |
| --- | --- |
| `channel.go` declarations of `FirstInitMarkerName`, `firstInitMarkerPath`, and `firstLineageAuth` | Name and storage declarations. The two assignment sites are gated construction and gated explicit authorization. |
| `NewChannel` live-marker lookup with lineage present | Residual disposal is unconditional on marker eligibility. This path creates the tombstone before rename. Its raw `Lstat` detects a residual entry, including a previously voided one. |
| `NewChannel` lookup without lineage, occupied-target check, and startup dispatch | The live gate controls authorization. The occupied-target check preserves owner startup and disables forensic admission without granting authorization. The dispatch reaches `completeStartupDirtyMark` for revalidation. |
| `firstInitMarkerAuthorizes` and `checkFirstInitMarkerConsumed` | Live eligibility requires both sidecars absent. The post-consumption check requires `.consumed` present and `.spent` absent. |
| `voidResidualFirstInitMarker`, `writeFirstInitMarkerSpent`, `consumeFirstInitMarker`, and `syncFirstInitMarkerDirectory` | Artifact writers and durability operations. The rename caller either disposes of a residual marker or has passed the live gate. |
| `AuthorizeFirstInitialization` | Authoritative live gate for explicit and machine-triggered authorization. |
| `InitializeBrandNewLineage` | Revalidates the pending or completed authorization, as applicable. |
| `completeStartupDirtyMark` | Live recheck and state-file absence check precede consumption. The post-consumption check is in the next call. |
| `dirtyMarkForensic` | Post-consumption gate applies only to the first-lineage write. An unavailable lineage without authorization is denied. Existing lineage writes do not use the first-init marker for authorization. |
| `Run` asynchronous startup dirty mark | Already-resolved startup skips the goroutine. Otherwise unavailable unauthorized startup degrades, or the goroutine enters the gated `completeStartupDirtyMark` and `dirtyMarkForensic` chain. |
| `internal/machine/machine.go` startup | The state and marker stats only decide whether to call `AuthorizeFirstInitialization`. That call applies the authoritative gate. |
| `redesign_a1_test.go` PERS-T4 and T9 | T4 provisions a marker before exercising a dirty-write failure through explicit authorization. T9 provisions a marker after checking ENOENT alone, then checks explicit authorization and the result API. |
| `redesign_rd2_a1_test.go` `rd2ActiveChannel` and its callers | Shared active-channel fixture writes a live marker and passes through `NewChannel`. |
| `redesign_rd2_a3_test.go` direct `dirtyMarkForensic` calls | Existing dirty-mark failure and ownership fixtures. Calls remain inside production dirty-mark checks. |
| `redesign_rd_rework_test.go` PERS-T2, T8, T9, T10 | T2 directly invokes an existing-lineage dirty mark. T8 uses explicit authorization. T9 covers construction and explicit entry, inspects consumed bytes, rejects the consumed path on restart, and uses a directory for the conflict. T10 checks the result API for unusable lineage. |
| `redesign_rd3_a1_test.go` PERS-A/B/C/D and marker helpers | A observes consumption before a state-write failure. B covers residual disposal with each lineage kind and a rename conflict. C exercises explicit initialization. D provides the occupied target. Helper stats and reads are evidence checks. |
| `redesign_rd4_test.go` PERS-E/F | Exercises constructor and explicit authorization with real files. Artifact reads and absence checks are test evidence. |
| `internal/kernel/singbox/conntracker_diag_test.go` | Fixture provisions the live marker and reaches the constructor gate. The kernel package is outside the RD4 self-test gates. |
| `RD3-A1-RECEIPT.md` | Historical references and fixture notes. Documentation has no runtime authorization role. |

## Tests and fixture disclosures

| Case | Test | Fixture and assertion |
| --- | --- | --- |
| T-RD4-PERS-E | `TestRD4_PERS_E_ResidualMarkerCannotAuthorizeAfterRenameFailure` | Seeds valid nonzero lineage and a live marker. A directory occupies the real rename destination. Checks DEGRADED_DISABLED, unchanged lineage and live marker, and a readable nonempty `.spent` file. Deletes the lineage and removes the directory, then checks construction and explicit authorization separately for non-admission, a false initialization result, and absent state. Starts production `Run` and checks DEGRADED_DISABLED and continued state absence. |
| T-RD4-PERS-F | `TestRD4_PERS_F_FirstInitializationMarkerGate` | A fresh empty marker gives ACTIVE, a zero-valued dirty lineage at sequence 1, and a consumed empty marker with no tombstone. A live marker plus a prewritten `.spent` in a fresh directory gives no authorization or lineage file. |

The E restart uses two real channels in the same temporary directory, with the first shut down before removing the lineage. The rename failure comes from the filesystem. The tests exercise production entry points without replacing consumption or assigning authorization flags. The disk checks read the artifacts back through the filesystem. They do not simulate a hardware power loss. The F tombstone fixture is prewritten to isolate authorization from residual-marker disposal.

RD3-PERS-A/B/C/D and PERS-T9/T10 assertions remain intact. RD3-PERS-B's rename-conflict subtest still verifies startup state and preservation of the original lineage. The separate E case adds the on-disk tombstone and restart assertions.

## Self-test results

All commands ran with `GOFLAGS=-p=1`, `GOMAXPROCS=4`, and `nice -n 10`.

| Gate | Result | Complete log |
| --- | --- | --- |
| `go vet ./internal/diagnostics/` | PASS (exit 0, no diagnostics) | [rd4-logs/vet.log](rd4-logs/vet.log) |
| `go test -race -count=1 -v -run 'PERS\|LIFE\|RD3\|RD4' ./internal/diagnostics/` | PASS (7.553s) | [rd4-logs/named-race.log](rd4-logs/named-race.log) |
| `go test -count=2 -v -run 'PERS\|LIFE' ./internal/diagnostics/` | PASS (both iterations, 11.951s) | [rd4-logs/pers-life-count2.log](rd4-logs/pers-life-count2.log) |
| `go test -count=1 -timeout=30m -parallel=1 -v ./internal/diagnostics/` | PASS (782.333s) | [rd4-logs/full-serial.log](rd4-logs/full-serial.log) |

Log paths are relative to `/root/log1-node-build`.

### Initial attempts and RD3 D1

The first named race run and both iterations of the first PERS/LIFE repeat failed `TestRDRework_PERS_T9_FirstInitThroughRunPath/marker_rename_failure` at `redesign_rd_rework_test.go:333` with `timeout waiting for degraded owner exit`. The new occupied-target rejection had skipped the existing owner startup and shutdown path. The fix preserves that path without granting first-init authorization. The test assertion is unchanged. [Initial named race output](rd4-logs/named-race-initial.log), [initial PERS/LIFE repeat output](rd4-logs/pers-life-count2-initial.log).

The initial full run was interrupted after the named gates identified the regression, so the corrected full run could start within the same resource limits. [Interrupted full output](rd4-logs/full-serial-interrupted.log).

The corrected PERS/LIFE repeat was green on both iterations. The unclassified RD3 D1 failure did not reproduce. The initial failure above was classified as an RD4 implementation regression.

## Out-of-scope observations

- The existing comment in `internal/machine/machine.go` describes consumption only when lineage is absent. Construction also disposes of leftovers alongside existing lineage. The machine caller remains a precheck and required no code change.
- M-02 final-candidate Gate-P remains coordinator-owned per the brief. RD4 did not modify panel, forensic state schema, the frozen spec, or RD-02 through RD-07 code and assertions.
