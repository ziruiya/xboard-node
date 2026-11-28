package relay

import "github.com/cedar2025/xboard-node/internal/health"

// HealthSnapshot exposes the effective per-rule targets for the
// SB-AUTOHEAL H0 leg_check reporter. Read-only; it never mutates relay
// state. Expected values come from the applied rule spec, effective
// values from the running runtime (resolved target IP + spec port).
func (m *Manager) HealthSnapshot() []health.LegTarget {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]health.LegTarget, 0, len(m.running))
	for code, rt := range m.running {
		out = append(out, health.LegTarget{
			RuleCode:     code,
			TargetHost:   rt.targetIP,
			TargetPort:   rt.spec.TargetPort,
			ExpectedHost: rt.spec.TargetHost,
			ExpectedPort: rt.spec.TargetPort,
		})
	}
	return out
}

// AppliedVersion reports the relay config version currently applied,
// for the AUTOHEAL config_drift segment.
func (m *Manager) AppliedVersion() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.appliedVersion
}
