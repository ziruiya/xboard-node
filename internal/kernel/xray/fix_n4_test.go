package xray

// FIX-N4 regression tests.
//
// F-N-14-61/63/89/90: LimitDispatcher released the read lock and then
// traversed / incremented the plain limitedIPs map, so concurrent
// checkDeviceLimit / delConn / GetConnectionState could panic with
// "concurrent map iteration and map write" or increment a nil map.
// These tests hammer all three entry points concurrently and must
// pass under `go test -race`.
//
// F-N-15-5: RemoveUsers advanced the snapshot even when a single
// RemoveUser failed. The selective-failure fake below proves a
// partial failure returns an error and does not advance the snapshot,
// so the failed user's credential stays in the effective set.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vmess"

	"github.com/ziruiya/xboard-node/internal/model"
)

func TestFixN4DispatcherConcurrentMapAccess(t *testing.T) {
	ld := newTestDispatcher()
	limited := userEmail(1)
	unlimited := userEmail(2)
	ld.UpdateLimits(
		map[string]int{limited: 1, unlimited: 2},
		map[string]int{limited: 3},
		nil,
	)

	const workers = 8
	const iters = 300
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ip := fmt.Sprintf("10.0.%d.%d", w, i%5)
				// Existing-IP fast path (the old nil-map increment site).
				ld.checkDeviceLimit(limited, "1.1.1.1", true)
				// New-IP / over-limit paths.
				ld.checkDeviceLimit(limited, ip, true)
				// Unlimited fast path.
				ld.checkDeviceLimit(unlimited, ip, true)
				// Close path: deletes per-email map entries when the
				// last connection for an IP goes away.
				ld.delConn(limited, "1.1.1.1")
				ld.delConn(limited, ip)
				ld.delConn(unlimited, ip)
				// State snapshot: previously iterated the live maps
				// after releasing RLock.
				_, _ = ld.GetConnectionState()
			}
		}(w)
	}
	wg.Wait()

	// Dispatcher must still be functional and consistent afterwards.
	if ld.checkDeviceLimit(limited, "9.9.9.9", true) {
		t.Fatal("limited user first connection after concurrent run should be allowed")
	}
	alive, _ := ld.GetConnectionState()
	if len(alive[1]) == 0 {
		t.Fatal("expected the post-run connection to appear in GetConnectionState")
	}
}

func TestFixN4DispatcherExistingIPIncrementAfterLastConnClose(t *testing.T) {
	// Deterministic interleaving of the F-N-14-63/90 scenario in a
	// tight loop: the only connection closes (deleting the per-email
	// map) while another goroutine re-checks the same existing IP.
	ld := newTestDispatcher()
	email := userEmail(1)
	ld.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 2}, nil)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				ld.checkDeviceLimit(email, "1.1.1.1", true)
				ld.delConn(email, "1.1.1.1")
			}
		}()
	}
	wg.Wait()
}

// selectiveFailUserManager is a UserManager whose RemoveUser fails
// only for emails in failRemoveFor, enabling partial-failure injection.
type selectiveFailUserManager struct {
	accounts      map[string]string // email -> UUID
	failRemoveFor map[string]bool
}

func (f *selectiveFailUserManager) AddUser(_ context.Context, mu *protocol.MemoryUser) error {
	if _, exists := f.accounts[mu.Email]; exists {
		return errors.New("user already exists")
	}
	acc, ok := mu.Account.(*vmess.MemoryAccount)
	if !ok {
		return errors.New("unexpected account type")
	}
	f.accounts[mu.Email] = acc.ID.String()
	return nil
}

func (f *selectiveFailUserManager) RemoveUser(_ context.Context, email string) error {
	if f.failRemoveFor[email] {
		return errors.New("injected remove failure")
	}
	if _, exists := f.accounts[email]; !exists {
		return errors.New("user not found")
	}
	delete(f.accounts, email)
	return nil
}

func (f *selectiveFailUserManager) GetUsers(_ context.Context) []*protocol.MemoryUser {
	var out []*protocol.MemoryUser
	for email := range f.accounts {
		if u := f.GetUser(context.Background(), email); u != nil {
			out = append(out, u)
		}
	}
	return out
}

func (f *selectiveFailUserManager) GetUsersCount(_ context.Context) int64 {
	return int64(len(f.accounts))
}

func (f *selectiveFailUserManager) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	uuidStr, ok := f.accounts[email]
	if !ok {
		return nil
	}
	id, err := uuid.ParseString(uuidStr)
	if err != nil {
		return nil
	}
	return &protocol.MemoryUser{
		Email:   email,
		Account: &vmess.MemoryAccount{ID: protocol.NewID(id), Security: protocol.SecurityType_AUTO},
	}
}

func TestFixN4RemoveUsersPartialFailureKeepsSnapshot(t *testing.T) {
	uuidC := "33333333-3333-3333-3333-333333333333"
	um := &selectiveFailUserManager{
		accounts: map[string]string{
			userEmail(1): uuidA,
			userEmail(2): uuidB,
			userEmail(3): uuidC,
		},
		failRemoveFor: map[string]bool{userEmail(2): true},
	}
	users := []model.UserSpec{
		{ID: 1, UUID: uuidA},
		{ID: 2, UUID: uuidB},
		{ID: 3, UUID: uuidC},
	}
	x := &Xray{users: append([]model.UserSpec(nil), users...)}
	toRemove := []model.UserSpec{users[0], users[1]}
	kept := []model.UserSpec{users[2]}

	removed, err := x.applyRemoveUsersUM(um, toRemove, kept)
	if err == nil {
		t.Fatal("partial RemoveUser failure must return an error, not nil")
	}
	if removed != 0 {
		t.Fatalf("removed = %d on failure, want 0 (snapshot not advanced)", removed)
	}
	// Snapshot must NOT advance: it still holds the full original set,
	// including the failed user 2 whose credential remains effective.
	if len(x.users) != 3 {
		t.Fatalf("snapshot advanced on failure: x.users = %+v, want all 3 original users", x.users)
	}
	for i, want := range users {
		if x.users[i].ID != want.ID || x.users[i].UUID != want.UUID {
			t.Fatalf("snapshot[%d] = %+v, want %+v", i, x.users[i], want)
		}
	}
	// The failed user's credential must still be live in the kernel fake.
	if got := um.accounts[userEmail(2)]; got != uuidB {
		t.Fatalf("failed user's credential = %q, want still-effective %q", got, uuidB)
	}
}

func TestFixN4RemoveUsersAllFailureKeepsSnapshot(t *testing.T) {
	um := &selectiveFailUserManager{
		accounts: map[string]string{
			userEmail(1): uuidA,
			userEmail(2): uuidB,
		},
		failRemoveFor: map[string]bool{userEmail(1): true, userEmail(2): true},
	}
	users := []model.UserSpec{{ID: 1, UUID: uuidA}, {ID: 2, UUID: uuidB}}
	x := &Xray{users: append([]model.UserSpec(nil), users...)}

	if _, err := x.applyRemoveUsersUM(um, users, nil); err == nil {
		t.Fatal("all-fail removal must return an error")
	}
	if len(x.users) != 2 {
		t.Fatalf("snapshot = %+v, want both users kept", x.users)
	}
}

func TestFixN4RemoveUsersSuccessAdvancesSnapshot(t *testing.T) {
	uuidC := "33333333-3333-3333-3333-333333333333"
	um := &selectiveFailUserManager{
		accounts: map[string]string{
			userEmail(1): uuidA,
			userEmail(2): uuidB,
			userEmail(3): uuidC,
		},
		failRemoveFor: map[string]bool{},
	}
	users := []model.UserSpec{
		{ID: 1, UUID: uuidA},
		{ID: 2, UUID: uuidB},
		{ID: 3, UUID: uuidC},
	}
	x := &Xray{users: append([]model.UserSpec(nil), users...)}
	kept := []model.UserSpec{users[2]}

	removed, err := x.applyRemoveUsersUM(um, users[:2], kept)
	if err != nil {
		t.Fatalf("healthy removal error = %v, want nil", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	if len(x.users) != 1 || x.users[0].ID != 3 {
		t.Fatalf("snapshot = %+v, want only user 3 kept", x.users)
	}
	if _, ok := um.accounts[userEmail(1)]; ok {
		t.Fatal("user 1 credential should be gone from kernel after successful removal")
	}
	if _, ok := um.accounts[userEmail(2)]; ok {
		t.Fatal("user 2 credential should be gone from kernel after successful removal")
	}
}

// NU-L1 T-1 (adapted from lineage-3 H-16 test, R2
// TestApplyRemoveUsersUMPartialFailureCanBeRetried): after a partial
// failure the snapshot stays at the original set (FIX-N4 semantics),
// and a caller retry against the target kept set converges both the
// snapshot and the kernel accounts. The R2 original expected the
// snapshot to advance to the successfully removed subset; main's
// FIX-N4 semantics deliberately do not advance on any failure.
func TestFixN4RemoveUsersRetryAfterPartialFailureConverges(t *testing.T) {
	uuidC := "33333333-3333-3333-3333-333333333333"
	um := &selectiveFailUserManager{
		accounts: map[string]string{
			userEmail(1): uuidA,
			userEmail(2): uuidB,
			userEmail(3): uuidC,
		},
		failRemoveFor: map[string]bool{userEmail(2): true},
	}
	users := []model.UserSpec{
		{ID: 1, UUID: uuidA},
		{ID: 2, UUID: uuidB},
		{ID: 3, UUID: uuidC},
	}
	x := &Xray{users: append([]model.UserSpec(nil), users...)}
	kept := []model.UserSpec{users[2]}

	removed, err := x.applyRemoveUsersUM(um, users[:2], kept)
	if err == nil {
		t.Fatal("partial RemoveUser failure must return an error, not nil")
	}
	if removed != 0 {
		t.Fatalf("removed = %d on failure, want 0 (snapshot not advanced)", removed)
	}
	if len(x.users) != 3 {
		t.Fatalf("snapshot advanced on failure: x.users = %+v, want all 3 original users", x.users)
	}
	// Kernel fact after the partial failure: user 1 is really gone,
	// user 2 (the failed one) is still live. Bookkeeping intentionally
	// diverges until the caller converges it.
	if _, ok := um.accounts[userEmail(1)]; ok {
		t.Fatal("user 1 credential should be gone from kernel after its successful removal")
	}
	if got := um.accounts[userEmail(2)]; got != uuidB {
		t.Fatalf("failed user's credential = %q, want still-effective %q", got, uuidB)
	}

	um.failRemoveFor = map[string]bool{}
	removed, err = x.applyRemoveUsersUM(um, []model.UserSpec{users[1]}, kept)
	if err != nil {
		t.Fatalf("retry error = %v, want nil", err)
	}
	if removed != 1 {
		t.Fatalf("retry removed = %d, want 1", removed)
	}
	if len(x.users) != 1 || x.users[0].ID != 3 {
		t.Fatalf("snapshot after retry = %+v, want only user 3 kept", x.users)
	}
	if _, ok := um.accounts[userEmail(2)]; ok {
		t.Fatal("user 2 credential should be gone from kernel after the retry")
	}
	if got := um.accounts[userEmail(3)]; got != uuidC {
		t.Fatalf("kept user's credential = %q, want %q", got, uuidC)
	}
}
