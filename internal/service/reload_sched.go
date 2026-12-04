package service

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// reloadDebounceWindow is the coalescing window for ordinary config
// applies (N1-12 UDP-1 "E"). Bursts of panel edits otherwise each
// trigger a kernel Reload, and every Reload that rebuilds an inbound
// or replaces the instance kills all live UDP associations at once
// (see the UDP-0 investigation report). The brief allows 2-5 seconds;
// 3s sits in the middle. Security changes never wait (see
// isSecuritySensitiveApply).
const reloadDebounceWindow = 3 * time.Second

type configApplyOutcome uint8

const (
	configApplyFailed configApplyOutcome = iota
	configApplyApplied
	configApplyQueued
)

func configApplyResult(ok bool) configApplyOutcome {
	if ok {
		return configApplyApplied
	}
	return configApplyFailed
}

// configApplyBinding carries the poll or WS identity of a queued snapshot.
type configApplyBinding struct {
	pull             *pullResult
	usersApplied     bool
	userBaselineHash string
	wsRevision       *uint64
	wsSession        uint64
}

// pendingConfigApply is a deferred ordinary config apply. Applies are
// full-state snapshots, so a newer snapshot safely supersedes an older
// pending one. epoch is the config-intent generation at store time
// (LOG-1-R1 M-01): any newer intent — a security apply, an unchanged
// re-assertion, a cancel — advances Service.applyEpoch, and a fired
// snapshot whose epoch no longer matches is dropped at the event loop
// instead of being applied over the newer state.
type pendingConfigApply struct {
	ctx       context.Context
	candidate *model.NodeSpec
	hash      string
	users     []model.UserSpec
	epoch     uint64
	binding   *configApplyBinding
}

// applyConfig is the single funnel for runtime config applies. On top
// of applyConfigNow it adds, in order:
//
//  1. Unchanged skip — the incoming hash equals the last applied hash:
//     nothing to do (counted). Any pending ordinary apply is dropped,
//     because the latest intent is "stay as-is".
//  2. Immediate apply when debouncing is disabled (tests), when the
//     kernel is not running, or when nothing has been applied yet
//     (bootstrap and restart paths must not wait).
//  3. Security bypass — revocations, credential rotations and TLS
//     material changes apply immediately and supersede any pending
//     ordinary apply.
//  4. Debounce — ordinary changes are coalesced: only the latest
//     snapshot is applied, once, when the window expires.
func (s *Service) applyConfig(ctx context.Context, candidate *model.NodeSpec, hash string, users []model.UserSpec, binding *configApplyBinding) configApplyOutcome {
	if hash == s.lastConfigHash && !s.configNeedsApply {
		if s.cancelPendingApply() {
			s.reloadCoalesced.Add(1)
			nlog.Core().Info("config apply: pending ordinary reload dropped, newer intent is unchanged config")
		}
		s.reloadSkippedUnchanged.Add(1)
		nlog.Core().Debug("config apply skipped: effective config unchanged")
		return configApplyApplied
	}
	if s.debounceWindow <= 0 || !s.kernel.IsRunning() || s.appliedState.Config == nil {
		// An immediate apply is the newest intent: invalidate any
		// debounced snapshot still in flight (M-01).
		s.cancelPendingApply()
		return configApplyResult(s.applyConfigNow(ctx, candidate, hash, users))
	}
	if s.isSecuritySensitiveApply(users) {
		if s.cancelPendingApply() {
			s.reloadCoalesced.Add(1)
			nlog.Core().Info("config apply: pending ordinary reload superseded by security change")
		}
		s.reloadSecurityBypass.Add(1)
		nlog.Core().Info("config apply: security change, debounce bypassed")
		return configApplyResult(s.applyConfigNow(ctx, candidate, hash, users))
	}
	s.applyMu.Lock()
	replaced := s.pendingApply != nil
	s.applyEpoch++
	epoch := s.applyEpoch
	s.pendingApply = &pendingConfigApply{ctx: ctx, candidate: candidate, hash: hash, users: users, epoch: epoch, binding: binding}
	if s.applyTimer == nil {
		s.applyTimer = time.AfterFunc(s.debounceWindow, func() { s.firePendingApply(epoch) })
	}
	s.applyMu.Unlock()
	if replaced {
		s.reloadCoalesced.Add(1)
		nlog.Core().Info("config apply: ordinary reload coalesced into pending apply")
	} else {
		nlog.Core().Info("config apply: ordinary reload debounced", "window", s.debounceWindow.String())
	}
	return configApplyQueued
}

// isSecuritySensitiveApply classifies an apply that must not wait:
//   - TLS material rotation: the cert manager's current cert/key differ
//     from the material used by the last successful apply.
//   - User revocation: a user ID present in the last applied set is
//     absent from the incoming set.
//   - Credential rotation: a user ID present in both sets carries a
//     different UUID.
//
// The baseline is the last APPLIED state (appliedState), never a
// not-yet-applied snapshot. Node disable does not pass through here:
// it stops the kernel directly and is immediate by construction.
func (s *Service) isSecuritySensitiveApply(users []model.UserSpec) bool {
	if s.lastTLSHash != "" {
		if h := tlsMaterialHash(s.cert.TLSCert()); h != "" && h != s.lastTLSHash {
			return true
		}
	}
	if users == nil {
		return false
	}
	remaining := make(map[int]string, len(s.appliedState.Users))
	for _, u := range s.appliedState.Users {
		remaining[u.ID] = u.UUID
	}
	for _, u := range users {
		if old, ok := remaining[u.ID]; ok {
			if old != u.UUID {
				return true
			}
			delete(remaining, u.ID)
		}
	}
	return len(remaining) > 0
}

// debouncedApplyChannel returns the channel that carries a fired
// debounced apply back to the event loop, creating it on first use
// (Services built as struct literals in tests have no channel yet).
func (s *Service) debouncedApplyChannel() chan *pendingConfigApply {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.debouncedApplyCh == nil {
		s.debouncedApplyCh = make(chan *pendingConfigApply, 1)
	}
	return s.debouncedApplyCh
}

// firePendingApply runs on the debounce timer goroutine when the
// window expires. It must NOT execute the apply itself (F1): service
// apply state (lastConfigHash, appliedState, lastUsers, ...) is owned
// by the event loop and carries no synchronization, so a timer-side
// applyConfigNow races every event-loop apply. Instead the pending
// snapshot is handed back to the event loop (runEvents), which is the
// only goroutine that executes it — exactly how pullResults returns
// async pull outcomes to the loop. The timer goroutine touches only
// the applyMu-guarded pending slot and the channel. If the service is
// shutting down (the apply's context is done) the snapshot is dropped:
// the next start re-pulls full state anyway.
//
// The timer is bound to the epoch it was armed for (M-01): a late
// timer whose snapshot was superseded must not take the NEWER pending
// out of the slot. In that case it re-arms a timer for the pending
// that replaced its own, so the newer snapshot is never stranded.
func (s *Service) firePendingApply(epoch uint64) {
	s.applyMu.Lock()
	pending := s.pendingApply
	if pending == nil || s.applyTimer == nil {
		s.applyTimer = nil
		s.applyMu.Unlock()
		return
	}
	if pending.epoch != epoch {
		next := pending.epoch
		s.applyTimer = time.AfterFunc(s.debounceWindow, func() { s.firePendingApply(next) })
		s.applyMu.Unlock()
		return
	}
	// Keep the identity visible until the event loop consumes the delivery.
	s.applyTimer = nil
	s.applyMu.Unlock()
	select {
	case s.debouncedApplyChannel() <- pending:
	case <-pending.ctx.Done():
		nlog.Core().Debug("config apply: debounced reload dropped, service shutting down")
	}
}

// handleDebouncedApply executes a fired debounced apply. It runs on
// the event loop goroutine (see runEvents), serialized with all other
// applies. A failure leaves lastConfigHash untouched, so the next pull
// or push event re-drives the change.
//
// Before executing, the snapshot's epoch is re-validated against the
// current intent generation (M-01): a snapshot that was already in
// flight when a newer intent (security apply, cancel, unchanged
// re-assertion) landed is stale and must never overwrite it — most
// critically, a stale snapshot must never restore credentials a
// security apply just revoked.
func (s *Service) handleDebouncedApply(pending *pendingConfigApply) {
	if pending == nil {
		return
	}
	s.applyMu.Lock()
	currentEpoch := s.applyEpoch
	if pending.epoch == currentEpoch {
		s.pendingApply = nil
		s.applyEpoch++
	}
	s.applyMu.Unlock()
	if pending.epoch != currentEpoch {
		s.reloadStaleDropped.Add(1)
		nlog.Core().Info("config apply: stale debounced reload dropped, superseded by a newer intent",
			"snapshot_epoch", pending.epoch, "current_epoch", currentEpoch)
		return
	}
	if pending.ctx.Err() != nil {
		nlog.Core().Debug("config apply: debounced reload dropped, service shutting down")
		return
	}
	nlog.Core().Info("config apply: debounced reload firing")
	binding := pending.binding
	users := pending.users
	if binding != nil {
		if binding.pull == nil {
			if !s.currentWSSession(binding.wsSession) {
				return
			}
		} else {
			if !s.pullConfigCurrent(*binding.pull) {
				return
			}
			// A user update may have landed while the config was waiting.
			if !s.pullUsersCurrent(*binding.pull) || s.lastUserHash != binding.userBaselineHash {
				users = nil
				if binding.pull.users != nil {
					s.userFullSyncNeeded = true
				}
			}
		}
	}
	if !s.applyConfigNow(pending.ctx, pending.candidate, pending.hash, users) {
		s.configFullSyncNeeded = true
		if binding != nil && binding.pull == nil {
			s.requestWSResync(pending.ctx, "config_apply_failed")
		}
		return
	}
	if binding == nil {
		return
	}
	if binding.pull == nil {
		s.finishWSConfig(binding.wsRevision, binding.wsSession)
		return
	}
	result := *binding.pull
	usersApplied := users != nil || (binding.usersApplied && s.pullUsersCurrent(result) &&
		(result.users == nil || result.userHash == s.lastUserHash))
	s.commitPullResources(result, true, users != nil)
	s.finishPull(result, true, usersApplied, users != nil)
}

func (s *Service) pendingConfigRevision() *uint64 {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.pendingApply == nil || s.pendingApply.binding == nil {
		return nil
	}
	binding := s.pendingApply.binding
	if binding.pull != nil {
		return binding.pull.panelConfigRevision
	}
	if s.currentWSSession(binding.wsSession) {
		return binding.wsRevision
	}
	return nil
}

func (s *Service) hasPendingConfig() bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.pendingApply != nil
}

// cancelPendingApply drops any deferred ordinary apply, including one
// the timer already fired into the delivery channel but the event loop
// has not executed yet — a superseding apply (unchanged intent or a
// security change) must not be followed by the stale snapshot. It
// reports whether one was pending. Cancelling also advances the intent
// epoch (M-01), so a snapshot already past the channel drain (taken by
// the timer but not yet delivered) is dropped by the epoch check in
// handleDebouncedApply instead of being applied.
func (s *Service) cancelPendingApply() bool {
	s.applyMu.Lock()
	s.applyEpoch++
	if s.applyTimer != nil {
		s.applyTimer.Stop()
		s.applyTimer = nil
	}
	had := s.pendingApply != nil
	s.pendingApply = nil
	ch := s.debouncedApplyCh
	s.applyMu.Unlock()
	if ch != nil {
		select {
		case <-ch:
			had = true
		default:
		}
	}
	return had
}

// tlsMaterialHash hashes the current TLS cert+key material; empty when
// no material is loaded.
func tlsMaterialHash(tls kernel.TLSCert) string {
	if len(tls.CertPEM) == 0 && len(tls.KeyPEM) == 0 {
		return ""
	}
	h := sha256.New()
	h.Write(tls.CertPEM)
	h.Write(tls.KeyPEM)
	return fmt.Sprintf("%x", h.Sum(nil))
}
