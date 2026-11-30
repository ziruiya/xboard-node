package service

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

// SB-GOV G1: a governance-only change (speed_limit_bps appears or is
// released) must change the user hash so the new spec is re-applied
// instead of being treated as unchanged.
func TestComputeUserHashIncludesSpeedLimitBps(t *testing.T) {
	base := []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 100}}
	governed := []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 100, SpeedLimitBps: 102400}}
	if computeUserHash(base) == computeUserHash(governed) {
		t.Error("user hash must change when speed_limit_bps is added")
	}
	released := []model.UserSpec{{ID: 1, UUID: "u1", SpeedLimit: 100, SpeedLimitBps: 0}}
	if computeUserHash(governed) == computeUserHash(released) {
		t.Error("user hash must change when speed_limit_bps is released")
	}
}
