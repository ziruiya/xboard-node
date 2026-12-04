# LOG-2 Redesign A1 Report

Usage tag: `Xboard＋LOG2-REDESIGN`

## Changed files

- `internal/diagnostics/channel.go`
- `internal/diagnostics/collector.go`
- `internal/diagnostics/wire.go`
- `internal/diagnostics/redesign_a1_test.go`
- `internal/diagnostics/channel_m06_test.go`
- `internal/diagnostics/forensic_test.go`
- `RD-A1-REPORT.md`

## Design decisions

- **M-D01**: Added atomic forensic startup dirty-marking through the persistence owner. A corrupt state or ENOENT lineage-loss state degrades LOG-2. Brand-new lineage creation requires an explicit authorization method and is never inferred from ENOENT.
- **M-D02**: Added live/durable/published watermark tracking and report publication from the durable snapshot.
- **M-D03/M-D32/M-D33**: Added optional `dropped_counter_base_unverified` to forensic shard headers. The marker is computed from persisted historical distrust or durable/live lag and is identical across shards in a seal snapshot.
- **M-D04**: Persistence requests carry seq and value; the owner emits a success ACK only after the atomic write sequence completes. Runtime ACK updates the durable watermark.
- **M-D05/RF-02**: Added independent owner lifecycle, a shared 2-second exit budget, and explicit CLEAN_STOP/UNCLEAN_STOP/OWNER_UNJOINED exit results. Owner references and ownership remain until owner exit; no second owner is started.
- **M-D06/M-D07**: Added explicit window and subsystem state representations, including abandoned-window and stopped/unclean states.
- **M-D08**: Existing degradation facts remain window-local; legal reset occurs in new-window creation.
- **M-D09**: Added forensic call status types and stopped/draining guards for late internal calls.
- **M-D10**: Added a bounded, non-blocking state-log channel carrying only state names; no identities or raw exceptions are logged.
- **M-D32 state format**: The forensic state is JSON with `value`, `seq`, `clean_shutdown`, and `counter_base_unverified`; writes use temp file, fsync, rename, and directory fsync.

## Acceptance coverage

- PERS-T1: `TestPERS_T1BlockedWriteMidFlightCancel`
- PERS-T2: `TestPERS_T2CleanRestartAndAbnormalMarker`
- PERS-T3: `TestPERS_T3AtomicStateRoundTrip`
- PERS-T4: `TestPERS_T4DirtyMarkFailureDegradesLog2`
- PERS-T5: `TestPERS_T5ReportUsesDurableWatermark`
- PERS-T6: `TestPERS_T6ProcessLineageMarkerPersistsAcrossWindows`
- PERS-T7: `TestPERS_T7SecondOwnerForbidden`
- PERS-T8: `TestPERS_T8CoalescingRecoveryBounds`
- PERS-T9: `TestPERS_T9FirstInitializationAuthorization`
- PERS-T10: `TestPERS_T10LineageLossNeverAutoInitializes`
- PERS-T11: `TestPERS_T11LateCompletionOwnershipAndNoSecondOwner`
- PERS-T12: `TestPERS_T12HistoricalDistrustSurvivesCleanWrite`
- PERS-T13: `TestPERS_T13WatermarkLagRecoverable`
- PERS-T14: `TestPERS_T14SameWindowSnapshot`
- PERS-T15: `TestPERS_T15OptionalWireMarkerTrueFalseAbsent`
- LIFE-L1: `TestLIFE_L1LegalTransitions`
- LIFE-L2: `TestLIFE_L2ShutdownConcurrentSessionAndRollover`
- LIFE-L3: `TestLIFE_L3DrainingRejectsNewSketch`
- LIFE-L4: `TestLIFE_L4AbandonedWindowNoReport`
- LIFE-L5: `TestLIFE_L5SealedQueueSetReconciliation`
- LIFE-L6: `TestLIFE_L6DegradationResetAtNewWindow`
- LIFE-L7: `TestLIFE_L7SameWindowDisableEnableAbandonsWindow`
- LIFE-L8: `TestLIFE_L8StoppedLateCallDoesNotChangeM1`
- LIFE-L9: `TestLIFE_L9StateLogRedactedAndNonBlocking`

## Commands and results

- `go build ./...` — PASS
- `go test ./internal/diagnostics -run 'Test(PERS_|LIFE_)'` — PASS
- `go test ./internal/diagnostics -run 'TestBlockedForensicPersistDoesNotStallM1|TestR3BlockedPersistCancelDoesNotSecondPersist|TestM06SlowPanelDrainsWithinWindow'` — PASS
- `go test -timeout=600s ./internal/diagnostics/...` — PASS (`413.623s`)

## Spec points not implemented

No A1 spec point is left unimplemented in the stated scope. Agent-side PERS-T15 serialization and omitted/true/false handling are implemented; Panel-side consumption remains outside this package's A1 implementation scope.
