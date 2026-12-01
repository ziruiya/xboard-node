# RD-A2 Report

## Changed files

- `internal/diagnostics/collector.go`
- `internal/diagnostics/forensic.go`
- `internal/diagnostics/forensic_test.go`
- `internal/diagnostics/SCHEMA.md`
- `RD-A2-REPORT.md`

## Implementation

- Moved P-02 domain-target attribution to new-session observation time. Resolved domain sessions enter real-IP sketches and count zero; unresolved domain sessions count once at observation and are not rewritten by later resolution or close.
- Kept carried-domain attribution at carry-in and left later closes from re-adding `domain_target_sessions`. Resolved carried domains retain the carried fact while IP re-derivation remains normal.
- Made the final seal wire-row barrier clear all seven sketch fields for every forensic row whenever the window-level untracked degradation flag is set, and made the report header saturated whenever that flag or overflow saturation is set.
- Preserved counts-only migration and no-full-sketch behavior, including preventing existing users from returning to full sketches after whole-window untracked degradation.
- Registered the frozen P-02 and saturation definitions in `internal/diagnostics/SCHEMA.md`.
- Replaced the wrong R3 domain-count assertion with P-02 attribution tests.

## Acceptance tests

- `F3-T1`: `TestF3T1ExistingSketchWholeWindowSealSuppression` — existing sketch, failed migration/counts budget, registry saturation, and whole-window seal suppression.
- `F3-T2`: included in `TestF3T2MigrationFailureHistoricalCountsPreservedAndF3T3NoFabricatedCounts` — historical counts remain after migration/storage pressure.
- `F3-T3`: included in `TestF3T2MigrationFailureHistoricalCountsPreservedAndF3T3NoFabricatedCounts` — unavailable new activity does not fabricate complete counts.
- `F3-T4`: `TestF3T4RegistryCountsRecoveryOnlyAppliesNextWindow` — recovery is confined to a later window.
- `P02-T1`: `TestP02T1ResolvedDomainConnectionEntersIPSketchWithZeroDomainCount`.
- `P02-T2`: `TestP02T2UnresolvedCountAtObservationDoesNotRollBack`.
- `P02-T3`: `TestP02T3UnresolvedSessionAliveAtSealIsNotMissed`.
- `P02-T4`: `TestP02T4CarriedDomainClosingLaterDoesNotReaddDomainCount`.
- `P02-T5`: `TestP02T5SpanningThreeWindowsCarriedFactPerWindow`.
- `P02-T6`: `TestP02T6ResolvedCarriedDomainCoexistsWithCarriedFact`.
- `P02-T7`: `TestP02T7BudgetFailureDoesNotImpersonateIPUnavailability`.

## Commands and results

- `go build ./...` — PASS.
- `go test ./internal/diagnostics/...` — PASS; package completed in 422.092s.
- `git diff --check` — PASS.

## Remaining

- Nothing unimplementable in the package scope.
