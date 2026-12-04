package service

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

type stateMachineKernel struct {
	*fakeKernel
	reloads int
	reject  bool
}

func (k *stateMachineKernel) Reload(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error {
	k.reloads++
	if k.reject {
		return kernel.ErrReloadKeepsRunning
	}
	return nil
}

func stateMachineService(t *testing.T, running bool) (*Service, *stateMachineKernel) {
	t.Helper()
	k := &stateMachineKernel{fakeKernel: &fakeKernel{running: running}}
	s := newTestService(k.fakeKernel)
	s.kernel = k
	s.cfg = &config.Config{}
	s.pullResults = make(chan pullResult, 1)
	if running {
		base := &model.NodeSpec{Protocol: "vless", ServerPort: 1000}
		users := []model.UserSpec{{ID: 1, UUID: "a"}}
		if s.applyConfig(context.Background(), base, computeConfigHash(base), users, nil) != configApplyApplied {
			t.Fatal("initial apply failed")
		}
		s.debounceWindow = time.Hour // Tests deliver timer callbacks on demand.
		s.appliedConfigRevision, s.appliedUserRevision = revision(1), revision(1)
	}
	t.Cleanup(func() { s.cancelPendingApply() })
	return s, k
}

type validatorStore struct {
	config, users string
	configCommits []string
}

func (v *validatorStore) snapshot(port int, rev uint64, tag string) controlplane.Snapshot {
	return controlplane.Snapshot{
		Config:         &model.NodeSpec{Protocol: "vless", ServerPort: port},
		ConfigRevision: revision(rev),
		ConfigETag:     &tag,
		CommitConfig: func(applied bool) {
			if applied {
				v.config = tag
				v.configCommits = append(v.configCommits, tag)
			}
		},
	}
}

func stateMachinePull(t *testing.T, s *Service, source controlplane.Source) {
	t.Helper()
	s.source = source
	ctx := context.Background()
	s.pullViaAPIAsync(ctx)
	s.applyPullResult(ctx, receiveBatch1APoll(t, s))
}

func stateMachineSnapshot(t *testing.T, s *Service, snapshot controlplane.Snapshot) {
	t.Helper()
	stateMachinePull(t, s, batch1aPollSource{poll: func(context.Context) (controlplane.Snapshot, error) {
		return snapshot, nil
	}})
}

func deliverStateMachineTimer(t *testing.T, s *Service) *pendingConfigApply {
	t.Helper()
	s.applyMu.Lock()
	if s.pendingApply == nil || s.applyTimer == nil {
		s.applyMu.Unlock()
		t.Fatal("expected an armed config apply")
	}
	epoch := s.pendingApply.epoch
	s.applyTimer.Stop()
	s.applyMu.Unlock()
	s.firePendingApply(epoch)
	select {
	case pending := <-s.debouncedApplyChannel():
		return pending
	default:
		t.Fatal("timer failed to deliver the queued apply")
		return nil
	}
}

func TestConfigStateMachineDebounceCommitsOnlyAfterApply(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old", users: "old-users"}
	s.configRevision, s.userRevision = 2, 3
	next := v.snapshot(1001, 2, "new")
	next.Users = []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "b"}}
	next.UserRevision, next.UserETag = revision(2), new("new-users")
	next.CommitUsers = func(applied bool) {
		if applied {
			v.users = *next.UserETag
		}
	}
	stateMachineSnapshot(t, s, next)
	if v.config != "old" || v.users != "old-users" || k.reloads != 1 || *s.appliedConfigRevision != 1 ||
		*s.appliedUserRevision != 1 || s.polledConfigRevision != 0 || s.polledUserRevision != 0 {
		t.Fatal("queueing published config or users before the kernel apply")
	}
	pending := deliverStateMachineTimer(t, s)
	s.handleDebouncedApply(pending)
	s.handleDebouncedApply(pending)
	if v.config != "new" || v.users != "new-users" || !slices.Equal(v.configCommits, []string{"new"}) ||
		k.reloads != 2 || *s.appliedConfigRevision != 2 || *s.appliedUserRevision != 2 ||
		s.polledConfigRevision != 2 || s.polledUserRevision != 3 {
		t.Fatal("successful delayed apply did not publish exactly the queued identity")
	}
}

func TestConfigStateMachineDelayedFailureForcesFullPoll(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old"}
	next := v.snapshot(1001, 2, "retry")
	k.reject = true
	stateMachineSnapshot(t, s, next)
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "old" || len(v.configCommits) != 0 || !s.configFullSyncNeeded || *s.appliedConfigRevision != 1 {
		t.Fatal("failed delayed apply advanced state or lost the full poll requirement")
	}

	k.reject = false
	var full bool
	stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
		full = controlplane.IsFullPoll(ctx)
		return next, nil
	}})
	if !full || !s.configFullSyncNeeded || v.config != "old" {
		t.Fatal("retry was conditional or cleared the requirement while still queued")
	}
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if s.configFullSyncNeeded || v.config != "retry" || *s.appliedConfigRevision != 2 || k.reloads != 3 {
		t.Fatal("successful full poll did not apply, commit, and clear the requirement")
	}
}

func TestConfigStateMachineContinuousOverwriteCommitsOnlyLatest(t *testing.T) {
	for _, inFlight := range []bool{false, true} {
		t.Run(fmt.Sprintf("first_timer_delivered=%t", inFlight), func(t *testing.T) {
			s, k := stateMachineService(t, true)
			v := validatorStore{config: "old"}
			a, b := v.snapshot(1001, 2, "EA"), v.snapshot(1002, 3, "EB")
			stateMachineSnapshot(t, s, a)
			var stale *pendingConfigApply
			if inFlight {
				stale = deliverStateMachineTimer(t, s)
			}
			stateMachineSnapshot(t, s, b)
			s.handleDebouncedApply(stale)
			s.handleDebouncedApply(deliverStateMachineTimer(t, s))
			if !slices.Equal(v.configCommits, []string{"EB"}) || s.lastConfigHash != computeConfigHash(b.Config) || k.reloads != 2 {
				t.Fatalf("expected only B to apply and commit, commits=%v reloads=%d", v.configCommits, k.reloads)
			}
		})
	}
}

func TestConfigStateMachineFullPollWSInterleave(t *testing.T) {
	for _, wsFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("ws_first=%t", wsFirst), func(t *testing.T) {
			s, k := stateMachineService(t, true)
			v := validatorStore{config: "old"}
			httpSnapshot := v.snapshot(1001, 2, "http")
			ws := controlplane.Event{Type: controlplane.EventSyncConfig, Session: 1, StateRevision: revision(3),
				Config: &model.NodeSpec{Protocol: "vless", ServerPort: 1002}}
			s.wsResyncPending = true
			poll := func() {
				var full bool
				stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
					full = controlplane.IsFullPoll(ctx)
					return httpSnapshot, nil
				}})
				if !full {
					t.Fatal("expected a full poll")
				}
			}
			var stale *pendingConfigApply
			if wsFirst {
				s.handleWSEvent(context.Background(), ws)
				poll()
			} else {
				poll()
				stale = deliverStateMachineTimer(t, s)
				s.handleWSEvent(context.Background(), ws)
			}
			s.handleDebouncedApply(stale)
			if *s.appliedConfigRevision != 1 || s.wsConfigBaseline != 0 || len(v.configCommits) != 0 || !s.wsResyncPending {
				t.Fatal("queueing or stale delivery published a validator or revision, or cleared resync")
			}
			s.handleDebouncedApply(deliverStateMachineTimer(t, s))
			if *s.appliedConfigRevision != 3 || s.wsConfigBaseline != 1 || len(v.configCommits) != 0 ||
				s.lastConfigHash != computeConfigHash(ws.Config) || k.reloads != 2 {
				t.Fatal("WS did not apply exactly once with zero validator commits")
			}

			// An HTTP copy of the already applied WS config can commit its own
			// validator without touching the kernel.
			stateMachineSnapshot(t, s, v.snapshot(1002, 3, "ws-copy"))
			if !slices.Equal(v.configCommits, []string{"ws-copy"}) || k.reloads != 2 {
				t.Fatal("HTTP reconciliation did not commit the unchanged WS config")
			}
		})
	}

	t.Run("session_changed_before_delivery", func(t *testing.T) {
		s, k := stateMachineService(t, true)
		ctx := context.Background()
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Session: 1, StateRevision: revision(2),
			Config: &model.NodeSpec{Protocol: "vless", ServerPort: 1001}})
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, Session: 2})
		s.handleDebouncedApply(deliverStateMachineTimer(t, s))
		if *s.appliedConfigRevision != 1 || s.wsConfigBaseline != 0 || k.reloads != 1 {
			t.Fatal("obsolete WS session applied its queued config")
		}
	})
}

func TestConfigStateMachinePostSuccess304DoesNotReapply(t *testing.T) {
	s, k := stateMachineService(t, true)
	v := validatorStore{config: "old"}
	next := v.snapshot(1001, 2, "new")
	var sent []string
	source := batch1aPollSource{poll: func(context.Context) (controlplane.Snapshot, error) {
		sent = append(sent, v.config)
		if v.config == "new" {
			return controlplane.Snapshot{}, nil
		}
		return next, nil
	}}
	stateMachinePull(t, s, source)
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	stateMachinePull(t, s, source)
	if !slices.Equal(sent, []string{"old", "new"}) || k.reloads != 2 ||
		s.hasPendingConfig() || *s.appliedConfigRevision != 2 {
		t.Fatalf("304 did not retain the applied config, sent validators=%v reloads=%d", sent, k.reloads)
	}
}

func TestConfigStateMachineRestartWhilePendingConverges(t *testing.T) {
	first, _ := stateMachineService(t, true)
	second, k := stateMachineService(t, false)
	v := validatorStore{config: "old"}
	latest := v.snapshot(1001, 2, "latest")
	latest.Users = []model.UserSpec{{ID: 1, UUID: "a"}}
	var sent []string
	source := batch1aPollSource{poll: func(context.Context) (controlplane.Snapshot, error) {
		sent = append(sent, v.config)
		if v.config == "latest" {
			return controlplane.Snapshot{}, nil
		}
		return latest, nil
	}}
	stateMachinePull(t, first, source)
	if !first.hasPendingConfig() || v.config != "old" {
		t.Fatal("the original service did not leave a pending, uncommitted config")
	}
	first.cancelPendingApply()
	stateMachinePull(t, second, source)
	if !slices.Equal(sent, []string{"old", "old"}) || !slices.Equal(v.configCommits, []string{"latest"}) ||
		second.lastConfigHash != computeConfigHash(latest.Config) || k.startCalls != 1 {
		t.Fatal("fresh service did not fetch and apply the latest config")
	}
}

func TestConfigStateMachineQueuedConfigDoesNotDelayIndependentUsers(t *testing.T) {
	s, _ := stateMachineService(t, true)
	v := validatorStore{config: "old", users: "old-users"}
	next := v.snapshot(1001, 2, "new")
	next.Users = slices.Clone(s.lastUsers)
	next.UserRevision, next.UserETag = revision(2), new("new-users")
	userCommits := 0
	next.CommitUsers = func(applied bool) {
		if applied {
			v.users = *next.UserETag
			userCommits++
		}
	}
	stateMachineSnapshot(t, s, next)
	if v.config != "old" || v.users != "new-users" || *s.appliedConfigRevision != 1 || *s.appliedUserRevision != 2 {
		t.Fatal("independent user validator and revision did not commit while config was queued")
	}
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "new" || userCommits != 1 {
		t.Fatal("deferred config committed the independently applied users again")
	}
}

func TestConfigStateMachineQueuedUsersCannotUndoNewerWSUsers(t *testing.T) {
	s, _ := stateMachineService(t, true)
	v := validatorStore{config: "old", users: "old-users"}
	next := v.snapshot(1001, 2, "new")
	next.Users = []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "b"}}
	next.UserRevision, next.UserETag = revision(2), new("stale-users")
	next.CommitUsers = func(applied bool) {
		if applied {
			v.users = *next.UserETag
		}
	}
	stateMachineSnapshot(t, s, next)
	users := []model.UserSpec{{ID: 1, UUID: "rotated"}}
	s.handleWSEvent(context.Background(), controlplane.Event{Type: controlplane.EventSyncUsers, Users: users, StateRevision: revision(3)})
	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "new" || v.users != "old-users" || *s.appliedUserRevision != 3 || s.lastUserHash != computeUserHash(users) {
		t.Fatal("deferred config restored or committed obsolete users")
	}
}

func TestConfigStateMachineSkippedUsersForceAuthoritativeResync(t *testing.T) {
	s, k := stateMachineService(t, true)
	s.configRevision, s.userRevision = 2, 2
	oldUsers := []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "still-valid"}}
	latestUsers := []model.UserSpec{{ID: 1, UUID: "a"}, {ID: 2, UUID: "local"}}
	v := validatorStore{config: "old", users: "old-users"}
	next := v.snapshot(1001, 2, "new-config")
	next.Users = oldUsers
	next.UserRevision, next.UserETag = revision(2), new("old-users")
	userCommitted := false
	next.CommitUsers = func(applied bool) {
		if applied {
			userCommitted = true
			v.users = *next.UserETag
		}
	}

	stateMachineSnapshot(t, s, next)
	if !s.hasPendingConfig() || v.config != "old" || userCommitted {
		t.Fatal("combined snapshot did not remain pending without committing either validator")
	}

	s.handleWSEvent(context.Background(), controlplane.Event{
		Type: controlplane.EventSyncUsers, Users: latestUsers, StateRevision: revision(3),
	})
	if s.lastUserHash != computeUserHash(latestUsers) {
		t.Fatal("newer local users were not applied while the combined snapshot was pending")
	}

	s.handleDebouncedApply(deliverStateMachineTimer(t, s))
	if v.config != "new-config" || !slices.Equal(v.configCommits, []string{"new-config"}) ||
		userCommitted || !s.userFullSyncNeeded || s.configFullSyncNeeded {
		t.Fatalf("config/user convergence state = config %q commits=%v user committed %v resync=%v config-resync=%v",
			v.config, v.configCommits, userCommitted, s.userFullSyncNeeded, s.configFullSyncNeeded)
	}
	if s.lastUserHash != computeUserHash(latestUsers) || k.updateCalls != 1 {
		t.Fatal("the skipped stale users were applied over the newer local snapshot")
	}

	var fullPoll bool
	authoritative := controlplane.Snapshot{
		Users: latestUsers, UserRevision: revision(4), UserETag: new("latest-users"),
		CommitUsers: func(applied bool) {
			if applied {
				userCommitted = true
				v.users = "latest-users"
			}
		},
	}
	stateMachinePull(t, s, batch1aPollSource{poll: func(ctx context.Context) (controlplane.Snapshot, error) {
		fullPoll = controlplane.IsFullPoll(ctx)
		return authoritative, nil
	}})
	if !fullPoll || s.userFullSyncNeeded || !userCommitted || v.users != "latest-users" ||
		s.lastUserHash != computeUserHash(latestUsers) || k.updateCalls != 1 {
		t.Fatalf("authoritative user resync failed: full=%v pending=%v committed=%v etag=%q users=%v updates=%d",
			fullPoll, s.userFullSyncNeeded, userCommitted, v.users, s.lastUsers, k.updateCalls)
	}
}
