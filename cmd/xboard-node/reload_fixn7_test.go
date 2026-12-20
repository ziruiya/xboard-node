package main

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
)

// F-N-01-101 regression: when a reload snapshot is already pending, a
// newer snapshot must replace it, not be dropped.
func TestEnqueueReloadCoalescesToLatest(t *testing.T) {
	ch := make(chan []*config.Config, 1)
	first := []*config.Config{{InstanceID: "first"}}
	second := []*config.Config{{InstanceID: "second"}}
	enqueueReload(ch, first)
	enqueueReload(ch, second)
	got := <-ch
	if len(got) != 1 || got[0].InstanceID != "second" {
		t.Fatalf("pending snapshot = %v, want the latest (second)", got)
	}
}
