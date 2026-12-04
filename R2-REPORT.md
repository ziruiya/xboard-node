# R2 implementation report

## M-01 — H-19 user snapshot convergence

Added a user-specific full-sync requirement. If a combined config/user snapshot is skipped because newer local users arrived while config application was pending, the config still commits independently, but the old user set and its ETag do not. The service keeps requesting reconciliation until a current REST user snapshot or successfully applied WS user snapshot clears the requirement; the skipped set is never replayed. Config synchronization state remains independent.

## M-02 — H-17 held ACK delivery binding

**Implementation changed.** `ackLocked` synchronously calls `m.client.PostRelayAckContext`; there is no queued or durable retry in this path, and a transport error only logs and returns. The `(version, held set)` deduplication identity is now recorded only when that call succeeds. A later `syncOnce` retries a failed ACK, while a delivered ACK remains deduplicated.

## M-03 — H-17 real swap recovery

Added a fake-clock test that places an unhealthy runtime in crash backoff, confirms the held result, advances past the backoff, then exercises the manager's actual overlapping-socket swap and runtime construction path. It verifies the applied ACK/version/hash, cleared held state, replacement runtime, and unchanged healthy runtime identity for the other rule. The test did not expose a production recovery defect.

## Added tests

- `TestConfigStateMachineSkippedUsersForceAuthoritativeResync`
- `TestH17HeldACKRetriesAfterTransportFailure`
- `TestH17HeldACKSuccessfulDeliveryIsDeduplicated`
- `TestH17RealSwapRecoversHeldRuleAfterBackoff`

## Panel ACK chain evidence

Panel source: GitHub ziruiya/suzuboard, main @ e2c5588c3f7f1509caae7031373bd082612227d5 (read 2026-12-04).

### Receive path
- `app/Http/Controllers/V2/Server/RelayAgentController.php:44` `ack()` validates `version` (required int ≥1), `hash` (nullable string), `applied` (required bool), `error` (nullable string); authenticates the machine (`authenticateMachine`), then calls `RelayConfigService::handleAck(...)` at line 53. A `false` return becomes HTTP 422 `unknown version or hash mismatch`; success returns `{"data": true}`.

### handleAck — `app/Services/Relay/RelayConfigService.php:478`
- Line 480: the ACK is matched to a `RelayConfigOutbox` row by `(machine_id, version)`; no such row → return `false` (nothing is recorded).
- Lines 484–487: if a non-null `hash` differs from the outbox `config_hash`, the machine's `relay_last_error` is set to `ack hash mismatch for v<version>`, an audit record `config.ack_hash_mismatch` is written, and the ACK is rejected (`false`).
- applied=false path (lines 489–496): the machine's `relay_last_error` is set to the supplied error text (fallback `agent failed to apply v<version>`); every `RelayRule` of that machine with `config_version = <version>` is updated to `status = RelayRule::STATUS_UNKNOWN` (`'UNKNOWN'`, `app/Models/RelayRule.php:41`) with `last_error` set; an audit record `config.ack_failed` is written; returns `true`. Crucially, `relay_applied_version` / `relay_applied_hash` are NOT touched on this path — the panel never advances the applied version on a failed (held) ACK.
- applied=true path (from line 499): runs in a DB transaction under a `lockForUpdate` row lock on the machine; the outbox row is marked `STATUS_ACKED`; the applied bookkeeping is monotonic — an ACK older than the confirmed `relay_applied_version` is audit-recorded but moves nothing. A non-stale applied ACK sets `relay_applied_version`, `relay_applied_hash`, `relay_applied_at` and clears `relay_last_error` to null (lines 529–534); if it is also the latest config version, rules contained in the ACKed document become `STATUS_APPLIED` and enabled rules still `STATUS_APPLYING` but absent from the document become `STATUS_NOT_APPLIED`. Revocation obligations are confirmed per rule against the ACKed document (an obligation is confirmed only when the document excludes the rule and the ACK version is ≥ the version that first excluded it).

### Retry / re-drive on the panel side
- The ACK itself is agent→panel only; the panel has no ACK retransmission. The panel-side self-healing loop is `app/Services/Relay/RelayReconcileService.php`, scheduled every five minutes (`app/Console/Kernel.php:59`, `suzu:relay-reconcile`): for an enabled machine whose `relay_applied_version < relay_config_version` and which has been silent >900 s, rules still `STATUS_APPLYING` are forced to `STATUS_UNKNOWN` (lines 58–70) — a lost held ACK therefore degrades to UNKNOWN, never to a false APPLIED. The same loop republishes whenever the desired document differs from the latest published outbox document, and a failed publish re-triggers next round (self-retrying). Combined with the R2 M-02 agent-side change (dedup identity recorded only after a successful send, so the next `syncOnce` re-sends a failed held ACK), a transient ACK transport failure is recovered from both sides.

### Display / consumption
- Admin API: `app/Http/Controllers/V2/Admin/RelayController.php:64-66` exposes per-machine `applied_version` (`relay_applied_version`), `applied_hash` (`relay_applied_hash`) and `last_error` (`relay_last_error`).
- Autoheal signals: `app/Services/Autoheal/PanelSignals.php:39-45` — when `relay_config_version != relay_applied_version`, the drift reason is `apply_error` if `relay_last_error` is set (else `version_behind`) and the relay state is reported as `BROKEN` (else `CONFLICT`); no drift → `APPLIED`.
