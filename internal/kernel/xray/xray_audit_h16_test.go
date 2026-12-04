package xray

import (
	"context"
	"errors"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

type auditH16UserManager struct {
	fakeUserManager
	failEmails map[string]error
}

func (f *auditH16UserManager) RemoveUser(ctx context.Context, email string) error {
	if err := f.failEmails[email]; err != nil {
		return err
	}
	return f.fakeUserManager.RemoveUser(ctx, email)
}

func TestApplyRemoveUsersUMFailureKeepsUserAndReturnsError(t *testing.T) {
	removeErr := errors.New("temporary kernel failure")
	um := &auditH16UserManager{
		fakeUserManager: fakeUserManager{accounts: map[string]string{userEmail(1): uuidA}},
		failEmails:      map[string]error{userEmail(1): removeErr},
	}
	x := &Xray{users: []model.UserSpec{{ID: 1}, {ID: 2}}}

	removed, err := x.applyRemoveUsersUM(um, []model.UserSpec{{ID: 1}})
	if removed != 0 || !errors.Is(err, removeErr) {
		t.Fatalf("remove result = (%d, %v), want (0, wrapped failure)", removed, err)
	}
	assertAuditH16UserIDs(t, x.users, 1, 2)
	if got := um.accounts[userEmail(1)]; got != uuidA {
		t.Fatalf("failed account = %q, want %q", got, uuidA)
	}
}

func TestApplyRemoveUsersUMPartialFailureCanBeRetried(t *testing.T) {
	removeErr := errors.New("specific account unavailable")
	um := &auditH16UserManager{
		fakeUserManager: fakeUserManager{accounts: map[string]string{
			userEmail(1): uuidA,
			userEmail(2): uuidB,
		}},
		failEmails: map[string]error{userEmail(2): removeErr},
	}
	x := &Xray{users: []model.UserSpec{{ID: 3}, {ID: 1}, {ID: 2}}}

	removed, err := x.applyRemoveUsersUM(um, []model.UserSpec{{ID: 1}, {ID: 2}})
	if removed != 1 || !errors.Is(err, removeErr) {
		t.Fatalf("partial remove result = (%d, %v), want (1, wrapped failure)", removed, err)
	}
	assertAuditH16UserIDs(t, x.users, 3, 2)
	if _, exists := um.accounts[userEmail(1)]; exists {
		t.Fatal("successful removal remains in fake account table")
	}
	if got := um.accounts[userEmail(2)]; got != uuidB {
		t.Fatalf("failed account = %q, want %q", got, uuidB)
	}

	um.failEmails = nil
	removed, err = x.applyRemoveUsersUM(um, []model.UserSpec{{ID: 2}})
	if removed != 1 || err != nil {
		t.Fatalf("retry result = (%d, %v), want (1, nil)", removed, err)
	}
	assertAuditH16UserIDs(t, x.users, 3)
	if _, exists := um.accounts[userEmail(2)]; exists {
		t.Fatal("retried account remains in fake account table")
	}
}

func TestApplyRemoveUsersUMSuccessRemovesRequestedUsers(t *testing.T) {
	um := &auditH16UserManager{
		fakeUserManager: fakeUserManager{accounts: map[string]string{
			userEmail(1): uuidA,
			userEmail(2): uuidB,
		}},
	}
	x := &Xray{users: []model.UserSpec{{ID: 1}, {ID: 2}, {ID: 3}}}

	removed, err := x.applyRemoveUsersUM(um, []model.UserSpec{{ID: 1}, {ID: 2}})
	if removed != 2 || err != nil {
		t.Fatalf("remove result = (%d, %v), want (2, nil)", removed, err)
	}
	assertAuditH16UserIDs(t, x.users, 3)
	if len(um.accounts) != 0 {
		t.Fatalf("fake accounts = %v, want none", um.accounts)
	}
}

func assertAuditH16UserIDs(t *testing.T, users []model.UserSpec, want ...int) {
	t.Helper()
	if len(users) != len(want) {
		t.Fatalf("user IDs = %+v, want %v", users, want)
	}
	for i, user := range users {
		if user.ID != want[i] {
			t.Fatalf("user IDs = %+v, want %v", users, want)
		}
	}
}
