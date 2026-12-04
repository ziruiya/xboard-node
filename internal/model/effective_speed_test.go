package model

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/panel"
)

// SB-GOV G1: unit consistency of the speed_limit_bps field — bytes/sec
// in the panel payload, the model and the agent token bucket.
func TestEffectiveSpeedBps(t *testing.T) {
	cases := []struct {
		name string
		spec UserSpec
		want int64
	}{
		{"unlimited", UserSpec{}, 0},
		{"mbps only", UserSpec{SpeedLimit: 1}, 125000},
		{"mbps 100", UserSpec{SpeedLimit: 100}, 12500000},
		{"bps only", UserSpec{SpeedLimitBps: 102400}, 102400},
		{"bps wins over mbps", UserSpec{SpeedLimit: 100, SpeedLimitBps: 102400}, 102400},
		{"bps zero falls back", UserSpec{SpeedLimit: 2, SpeedLimitBps: 0}, 250000},
	}
	for _, tc := range cases {
		if got := tc.spec.EffectiveSpeedBps(); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

// Conversion from the panel wire type must carry speed_limit_bps.
func TestUserSpecsFromPanelCarriesBps(t *testing.T) {
	specs := UserSpecsFromPanel([]panel.User{
		{ID: 7, UUID: "u-7", SpeedLimit: 100, SpeedLimitBps: 102400},
		{ID: 8, UUID: "u-8", SpeedLimit: 5},
	})
	if specs[0].SpeedLimitBps != 102400 || specs[0].EffectiveSpeedBps() != 102400 {
		t.Errorf("spec conversion lost bps: %+v", specs[0])
	}
	if specs[1].EffectiveSpeedBps() != 625000 {
		t.Errorf("legacy spec effective: got %d, want 625000", specs[1].EffectiveSpeedBps())
	}
}
