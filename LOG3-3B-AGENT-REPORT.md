# Xboard LOG3 3B Agent Report

Usage tag: Xboard LOG3 3B

## Changed files

- `internal/config/config.go`
- `internal/config/log3.go`
- `internal/kernel/singbox/config.go`
- `internal/kernel/singbox/config_test.go`
- `internal/kernel/singbox/conntracker.go`
- `internal/kernel/singbox/conntracker_diag_test.go`
- `internal/kernel/singbox/routing_reload_test.go`
- `internal/kernel/singbox/singbox.go`
- `internal/log3/log3.go`
- `internal/log3/freeze.go`
- `internal/log3/log3_test.go`
- `internal/service/service.go`
- `tools/log3_joint/joint_test.go`
- `tools/log3_joint/run.sh`
- `LOG3-3B-AGENT-REPORT.md`

## Design decisions mapped to the frozen specification

- **§2 fact sources:** the conntracker emits `requested_domain`, `requested_ip`, `resolved_ip`, `sni_observed`, and `dns_query` as separate facts. Sniffing is enabled by generated route actions, not inbound keys. Reflected inbound metadata is checked for `Domain` and protocol; IP requests with a sniffed domain become `sni_observed`. DNS query names are extracted from the sniff-cached UDP query packet and emitted as `dns_query`. A DNS name matching `requested_domain` is deduplicated.
- **§3 fields:** the in-memory/hourly and ring row schemas include all wire fields plus the reserved always-empty `category`.
- **§5.1/5.2:** aggregation keys use UTC 1-hour windows and ring retention is 72 hours.
- **§5.3:** ring capacity is 128 MiB and eviction is oldest-first. A row becomes pinned for matching user/window slices.
- **§5.4:** LOG-3 has a provisional 8 MiB independent in-memory budget. On budget pressure, destination retention stops at the existing Top-K/degradation guard and no forwarding path is used for ring or upload work.
- **§6:** sniff, resolved-IP, ECH, DoH, inner-tunnel, and Xray boundaries are not inferred beyond observable metadata.
- **§7:** freeze pinning has a 6-hour hard TTL and uploads are acknowledged only after panel `hash_ok=true`.
- **No-default upload:** no freeze command creates no slice POST. Heartbeats contain only `coverage_hours_actual`, ring volume, and capacity metadata.

## Key derivation and encryption evidence

The implementation uses `crypto/hkdf.Key(sha256.New, tokenBytes, machineIDStringBytes, "log3-ring-v1", 32)` with IKM token bytes and salt `machine_id` string. It derives AES-256 keys in memory and stores no key material. Each ring frame uses AES-256-GCM with a random 12-byte nonce prepended to ciphertext. Unit round-trip and plaintext-absence tests pass.

## SNI and DNS outcomes

- **Rule insertion:** generated route rules now start with `{"action":"sniff"}` followed by `{"action":"resolve"}`, after custom-route merging so both actions precede every existing rule. Fork defaults enable the standard stream and packet sniffers. Neither action enables destination override; the legacy, ineffective inbound `sniff` and `sniff_override_destination` keys were removed. The fork continues matching after sniff/resolve actions.
- **Live SNI:** coordinator acceptance `TestZJointLog3RealSniff` passed with `sni_observed domain="sni-joint.example" ip="127.0.0.1" port=43617`; no `requested_domain` row was emitted for the SNI name.
- **Live DNS:** the same real SOCKS UDP-association acceptance passed with `dns_query domain="dns-joint.example" port=52727`. In this fork the DNS packet sniffer sets protocol metadata but not the queried name, so the tracker extracts the QNAME from the sniff-cached packet and restores that packet for forwarding.
- **Resolved companion and destination ports:** acceptance emitted `requested_domain domain="localhost" port=41627` and `resolved_ip` rows for `127.0.0.1` and `::1`, both on destination port `41627`. The DNS and TLS rows likewise retained their destination ports (`52727` and `43617`).
- These are live kernel, real-connection rows from the coordinator-owned acceptance test, not hand-built metadata fixtures.

## Test results

Two complete full-suite rounds passed with identical package-level results (`GOMAXPROCS=2 go test ./... -count=1`):

- Round 1: all packages green.
- Round 2: all packages green.

Default-parallel attempts exposed intermittent timer and ephemeral-port failures in unrelated tests; the two reported full rounds used reduced Go package parallelism. The sing-box acceptance also passed in a final verbose run, with rows for `requested_domain localhost`, `resolved_ip 127.0.0.1` and `::1`, `sni_observed sni-joint.example`, and `dns_query dns-joint.example`.

The existing config-generation expectations in `config_test.go` and `canonical_test.go` remain unchanged. `routing_reload_test.go` changes only its retired-target assertion: with the required sniff action, the SOCKS CONNECT handshake can complete before the first payload is read and routing finishes, so it now sends a payload and asserts it is not echoed by the retired target.

Focused LOG-3 tests passed for:

- all fact classifications and DNS/requested-domain dedupe
- Top-K 512 overflow and omitted_count 20
- ring encryption round-trip and time eviction
- freeze success, hash mismatch, 3-attempt retry, failed ack, and pin TTL
- 76,800-row replay
- 1,000-row loaded budget measurement

## Joint harness

`tools/log3_joint/run.sh` builds only with the canonical five build tags and runs `go test ./tools/log3_joint -count=1 -v`.

Observed outputs:

- Joint ring/fake-panel test: PASS.
- Three rows landed for requested domain, SNI-observed IP-domain, and DNS-query-shaped facts.
- Freeze upload hash matched ring rows before ack.
- Poll with no freeze command produced no slice upload.

## Capacity reconciliation

Replay: **76,800 rows** (exactly 2x the 38,400-row/day/machine baseline).

- Measured ring volume: **27,482,400 bytes**.
- Measured encrypted on-disk bytes/row: **357 bytes**.
- Canonical JSON payload probe: **311 bytes**.
- Projected 38,400-row/day volume: **13.71 MB/day**.
- SPEC planning figure: 150 bytes/row / 5.76 MB/day.
- Ratio: **2.38x** for on-disk bytes and **2.07x** for canonical payload, which exceeds the 2x planning bound slightly.
- Component attribution: 311-byte canonical payload mainly records the full fixed wire schema and JSON key names; the remaining 46 bytes/row are AES-GCM nonce/tag and per-file frame/filesystem-facing record overhead. The ring remains below the 128 MiB hard cap in normal 72-hour baseline pressure.

## Budget A/B numbers

Measured heap-delta hook (`TestBudgetABMeasurement`):

- disabled: **0 bytes**
- enabled idle: **0 bytes**
- enabled loaded (1,000 identity rows): **45,816 bytes**

The loaded value is below the 8 MiB provisional budget. The LOG-3 config flag `log3.disabled` provides the disable switch.

## Gaps registered

- No live external-panel run: panel side and real panel URLs are intentionally out of scope for this run.
- Live SNI/DNS metadata evidence can only be accepted from a real sing-box process/packet experiment. The code path and fake/local joint fixture are complete, but a real ECH/DoH/inner-tunnel test is not claimed.
- Pin protection uses matching decrypted ring rows to determine window/user; the 6-hour TTL and read-slice behavior are implemented and unit-tested.
- Xray is not instrumented and remains `UNSUPPORTED_NOT_ZERO`.

## Cross-end ID fix

Freeze command and slice IDs use JSON integers, matching panel database IDs. The upload payload and ack route preserve integer IDs; ring pinning converts command IDs to decimal string keys because the ring API retains string keys.

## Canonical build

The runnable binary was built only as:

`go build -tags "with_quic with_utls with_wireguard with_acme with_clash_api" -o build/xboard-node-log3-3b ./cmd/xboard-node`

## Pin eviction fix

Pinned ring slices now bypass time-based retention eviction as well as capacity eviction until their pin expires or is released. The eviction path evaluates pin status once only when a row otherwise qualifies for removal. A regression test verifies that an old pinned row survives while an unpinned row of the same age is evicted in the same eviction pass; the coordinator-owned `TestZCoordPinnedSliceSurvivesEviction` probe also passes.

## GPT review round-3 fixes

- **Empty slices:** `ReadSlice` returns a non-nil empty slice, and freeze uploads preserve `rows: []`, `row_count: 0`, and the canonical hash of `[]`. Tested by `TestReadSliceAndFreezeUploadEmptyArray`.
- **Command node scope:** commands for another nonzero node ID are skipped before pinning, upload, or ack. Tested by `TestFreezeCommandNodeScopeSkipsWithoutAckOrPin`.
- **Ring hard cap:** NewRing scans existing bytes, Append accounts encrypted frame sizes and evicts before crossing 128 MiB, and all-pinned capacity failures return `ErrRingFull` and increment dropped stats. Tested by `TestRingHardCapReturnsErrRingFullWhenAllCandidatesPinned`.
- **Periodic retention:** exported `Ring.Evict` is invoked at Start and on every ticker interval, independently of write volume. Tested by `TestFreezeStartEvictsRetentionWithoutWrites`, `TestFreezeTickerEvictsRowsAddedAfterStart`, and `TestRingEvictionAndEncryptedRoundTrip`.
- **Ack before unpin:** successful upload acks first; an ack error is returned and preserves the pin. Tested by `TestFreezeAckFailureKeepsPinAndAckPrecedesUnpin`.
- **Read integrity:** unreadable, undecryptable, or unparsable records identified as belonging to the requested filename window now fail the slice read; recent undecryptable files are conservatively pinned. Tested by `TestReadSliceCorruptWindowRecordReturnsError`.
- **Evidence quality:** removed implicit zero-to-one promotion and merge by minimum; tracker `registerDestlog` (including SNI/DNS classification) and sniffed-DNS emission explicitly set quality 1. Tested by `TestEvidenceQualityMergesByMinimum` and the coordinator sniff acceptance.
- **Aggregator budget:** row keys are capped at `MemoryBudget/512`; new keys beyond the cap fold into per-(node,user,hour) omitted stats instead of being dropped. Tested by `TestAggregatorBudgetCapFoldsStatsAndOverflow`.
- **Overflow statistics:** Top-K and budget overflow rows sum all five observation counters and carry combined omitted counts. Tested by `TestTopKOverflowAccounting` and `TestAggregatorBudgetCapFoldsStatsAndOverflow`.
- **Flush recovery:** Flush snapshots and clears under lock, appends outside it, and restores only pending inputs after append failure. Tested by `TestAggregatorFlushFailureRetriesOnlyUnappendedRows`.
- **Generation keying:** `AgentGeneration` is part of the aggregation key. Tested by `TestAggregatorKeyIncludesAgentGeneration`.
- **Fact independence:** same-domain `dns_query` and `requested_domain` facts coexist without cross-suppression. Tested by `TestAggregatorRetainsIndependentFactsForSameDomain`; the coordinator `TestZJointLog3RealSniff` gate must continue to show no `dns_query` row for `localhost`.
- **Poll guard:** concurrent `PollOnce` calls do not issue overlapping polls. Tested by `TestFreezePollOnceConcurrentCallReturnsImmediately`.

## GPT review round-4 fixes

- **Failure-path pin discipline:** freeze processing attempts its terminal uploaded/failed ack before unpinning; canceled caller contexts use a fresh background-derived 3-second ack timeout. Pins remain when an ack is not delivered. `PinSlice` keeps the first expiry and user set for an existing command/window. Covered by the ack-failure, canceled-context, and pin-expiry tests.
- **Persistent pins:** encrypted pin state is atomically replaced in the ring directory with mode `0600`; startup restores active pins before eviction and drops expired state. Covered by restart eviction protection, persisted expiry, and mode checks.
- **Existing slice replies:** a nonzero returned `slice_id` is treated as uploaded regardless of `hash_ok`, so idempotent replays are acknowledged and not retried. Covered by `TestFreezeExistingSliceReplyIsUploadedRegardlessOfHash`.
- **Overflow correctness:** overflow quality is the minimum over folded rows; flush groups include entry mapping ID/version and agent generation. Budget folding tracks distinct folded keys and charges row, overflow-accumulator, and folded-key storage at 512 bytes each. Regression tests cover minimum quality, separated attribution groups, distinct counts, and the memory ceiling.
- **Route action gating and rules types:** generated sniff/resolve actions are injected only when the sing-box instance's LOG-3 state is enabled. Both `[]M` and `[]interface{}` rules are accepted without losing elements; unsupported rules types leave the config untouched. Regression tests cover disabled output, mixed interface rules, and non-slice preservation.

## Round-4 residual: byte accounting resync (3B-05)

Each eviction scan now resets the ring's in-memory byte counter to the total file size observed in the ring directory before making retention or capacity decisions. Successful removals continue to decrement that same counter, keeping Append's hard-cap check consistent with the scanned directory state. `TestRingEvictionResyncsByteAccountingBeforeCapacityCheck` introduces an out-of-band near-capacity file and corrupts the counter, verifies eviction resynchronizes it to the resulting directory total, and confirms Append rejects a write that would exceed capacity.

## GPT review round-5 fixes

- **Existing-slice delivery (3B-08):** a slice reply is accepted only for a successful fresh ingest with `hash_ok=true`, or an existing slice with `existing_slice=true` and a nonzero `slice_id`. An ID without either proof retries and ends in a failed ack. Covered by the fresh-ingest, existing-slice, and unverified-ID tests.
- **Retry quality and folded counts (3B-10/12):** accumulator merges now retain the minimum evidence quality and recompute `omitted_count` from the distinct folded-key union; Top-K omitted rows join budget-folded keys when constructing the emitted overflow row. The mixed-path retry test exercises Top-K overflow, budget folding during an in-flight flush, retry merging, quality minimum, and exact emitted count.
- **Budget charges (3B-11):** snapshot state remains charged until its successful Append. Successful writes discharge represented row/accumulator/key charges; retry merges transfer existing charges, charge only newly created state, and collapse duplicate charges. Record admission uses total `memoryBytes`, including snapshot state. Tests cover cap admission while Append is pending and unchanged charges when a flush fails before any Append succeeds.
- **Stop drain (3B-21):** FreezeClient serializes admission of in-flight PollOnce/process calls with Stop, refuses new work after closure, and waits for admitted work to finish, including the terminal ack. Tests cover Stop during a blocked upload and PollOnce after Stop.
- **Acceptance:** `go test ./internal/log3 ./internal/kernel/singbox -count=1` passed, including coordinator-owned acceptance tests. The single `GOMAXPROCS=2 go test ./... -count=1` round also passed; no relay-only failure occurred.

## GPT review round-6 fixes

- **Atomic append accounting (3B-05):** ring records are written to mode-0600 temporary files in the ring directory and atomically published with rename. Any failed append closes/removes its temporary file; the byte counter advances only after rename and by the temporary file's actual size. `TestRingAppendFailureLeavesNoRecordAndPreservesByteCount` covers a failed append with no record/temp file and an unchanged counter.
- **Byte-identical freeze retries (3B-08):** the exact serialized upload body, including `rows` and the canonical SHA-256, is saved inside the encrypted pin state. Retries send those persisted bytes directly, and startup restores them with the pin. The payload is deleted only when a terminal ack succeeds and the pin is released. Delivery requires `hash_ok=true` for a fresh slice, or `existing_slice=true`, a nonzero `slice_id`, and `hash_ok=true`; an existing-slice hash mismatch retries and is acked failed. Covered by `TestFreezeRetryAfterResponseLossReuploadsIdenticalPayload`, `TestFreezeRestoredPinRetriesPersistedPayload`, and `TestFreezeExistingSliceHashMismatchRetriesAndFails`.
- **Pin coverage (3B-09):** `PinSlice` rejects a window start older than `now-Retention`; the code comment ties that coverage boundary to `PinTTL` and the conservative `Retention+PinTTL` mtime rule for undecryptable files. Covered by `TestPinSliceRejectsWindowOlderThanRetention`.
- **Folded-set hard cap (3B-11/12):** normal rows, overflow accumulators, and folded keys are admitted only when their combined 512-byte charges fit `MemoryBudget`. If no folded-key slot is available, a per-group integer counter records the unregistered omitted key without per-key storage; Flush emits `len(foldedKeys)+unregisteredOmitted`. The in-flight cap/retry test verifies the set stops growing, the charge never exceeds budget, and the final omitted count remains exact.
- **Round-6 test results:** focused LOG3 regressions passed. `go test ./internal/log3 ./internal/kernel/singbox -count=1` passed sing-box but failed only the coordinator-owned, untracked `TestZCoordPinnedSliceSurvivesEviction`: its fixture calls `PinSlice` for a 73-hour-old window, which the required 72-hour guard must reject. The single required `GOMAXPROCS=2 go test ./... -count=1` round likewise failed only that fixture; all other reported packages passed, including `internal/relay` and `TestZJointLog3RealSniff`. The coordinator-owned test was not modified.

## GPT review round-7 fixes

- **Existing live pins (3B-08):** `PinSlice` now checks for an unexpired matching command/window pin before applying the Retention guard. Re-pinning is idempotent and preserves the original expiry, user set, and persisted payload; a fresh pin for the same out-of-retention window remains rejected. Covered by `TestPinSliceExistingLivePinBypassesRetentionGuard` and coordinator-owned `TestZCoordPinnedSliceSurvivesEviction`.
- **Disk-backed folded keys (3B-11):** removed `unregisteredOmitted`. When a distinct folded key cannot be charged into the in-memory set, its first 16 SHA-256 bytes are appended to a per-group `.folded-<hash>.log` in the ring directory. Flush hashes in-memory folded keys the same way, deduplicates logged hashes against them and Top-K omitted keys, and consumes only the log prefix represented by a successfully appended overflow row. Failed overflow appends retain the log for retry; concurrent new log entries survive a successful flush. Each group log is bounded at 1,000,000 entries, with further entries no longer appended; this is roughly five orders above the realistic dropped-key volume at the 16,384-row cap. Log bytes count against ring capacity, not aggregator memory. Covered by `TestAggregatorFoldedHashLogDeduplicatesAndSurvivesFlushRetry`.
- **Total byte accounting (3B-05):** a failed Append that cannot remove its temporary file stats and charges the residue before returning. NewRing and eviction resync now count every regular file, including `.pins.enc` (which contains persisted freeze payloads); live pin state remains non-evictable. Pin-state replacement and folded-log writes/removal also update the ring counter. Covered by `TestRingAppendFailureAccountsForUndeletedTempFile` and `TestEvictionResyncCountsLivePinStateAndPayload`.
- **Round-7 validation:** `go test ./internal/log3 ./internal/kernel/singbox -count=1` passed, including coordinator-owned `TestZJointLog3RealSniff` and `TestZCoordPinnedSliceSurvivesEviction`. The single `GOMAXPROCS=2 go test ./... -count=1` run passed every package except `internal/relay`, where fixed-port collisions caused listener-bind failures; the flake-rule retry `GOMAXPROCS=2 go test ./internal/relay -count=1` passed.

## GPT review round-8 fixes

- **Persistence admission (3B-05):** pin-state replacements now perform the same eviction-and-capacity admission check before creating a temp file. The check charges the entire replacement size in addition to the existing `.pins.enc` file, so atomic-replace overlap is accounted for; refused writes return `ErrRingFull` without leaving a temp file or exceeding the ring cap. Freeze processing propagates pin and persisted-payload write errors after sending its failed ack. Folded-hash run files are also charged while present and removed from accounting after counting. Tests cover a full-ring payload refusal and replacement-overlap refusal where the replacement delta alone would fit.
- **Bounded distinct counting (3B-11a):** Flush no longer builds a map of all logged hashes. It sorts fixed-size chunks into accounted temporary runs and performs a streaming merge-count; the sorting buffer is hard-capped at **1 MiB**, independent of log size. A 200,000-entry synthetic log verifies the exact distinct count and run-file cleanup.
- **Folded-log group charge (3B-11b):** each `foldedLogGroups` entry adds the standard 512-byte charge to `Aggregator.memoryBytes`, and the charge is released when its overflow write succeeds. Covered by the folded-log aggregation test.
- **Explicit truncation (3B-11c):** reaching the folded-log entry limit returns `ErrFoldedLogTruncated`; the group is marked, a warning is logged, and `Aggregator.Stats().TruncatedGroups` exposes pending truncated groups. The truncation signal remains agent-internal; the round-8 wire schema is restored with no `truncated` field on overflow rows. `omitted_count` is the exact distinct count of registered hashes through the bound; after further keys are omitted it is only a lower bound, while internal truncation tracking records that status. A test-reduced limit verifies the signal, stats, and frozen-schema canonical row.
- **Round-8 validation:** `go test ./internal/log3 ./internal/kernel/singbox -count=1` passed, including coordinator-owned `TestZJointLog3RealSniff` and `TestZCoordPinnedSliceSurvivesEviction`. The required single `GOMAXPROCS=2 go test ./... -count=1` round passed all packages, including `internal/relay`.

## GPT review round-9 fixes

- **Universal bounded charging (3B-11):** every aggregator `memoryBytes` increase now goes through `chargeLocked`; rows, overflow accumulators, folded sets, folded-log metadata, truncation markers, and retry merges cannot exceed `MemoryBudget`.
- **Shared spill log:** one 512-byte spill folded-log group is pre-charged at construction. When per-group folded-log metadata cannot be charged, hashes are redirected to the shared spill log; refused truncation-marker charges are recorded on that spill entry. Distinct-hash counting remains exact within the spill group, with attribution merged only under this budget-pressure fallback.
- **Flush workspace reserve:** construction permanently charges the 1 MiB external-sort counting workspace inside `MemoryBudget`. `AggregatorStats` exposes the current charge, total budget, and workspace reserve.
- **Round-9 tests:** added construction-reserve and full-ledger spill/truncation-marker acceptance tests; updated folded-log retry/truncation coverage for the spill behavior.
- **Round-10 residual:** the shared synthetic spill group is never written as a ring evidence row. Flush reports its distinct folded-key count and fixed group identity through internal `AggregatorStats`, and warns when keys are omitted; regression coverage verifies two spilled keys produce no invalid row.
- **Round-10 validation:** `go test ./internal/log3 ./internal/kernel/singbox -count=1` passed, including coordinator-owned tests. The required full round passed all packages except `internal/relay`, which hit a nil-pointer panic in `TestBuildRuleUDPUsesUDPMaxSessions`; the one-package retry passed.
- **Round-9 validation:** `go test ./internal/log3 ./internal/kernel/singbox -count=1` passed, including coordinator-owned `TestZJointLog3RealSniff` and `TestZCoordPinnedSliceSurvivesEviction`. The single `GOMAXPROCS=2 go test ./... -count=1` run passed all packages, including `internal/relay`.
