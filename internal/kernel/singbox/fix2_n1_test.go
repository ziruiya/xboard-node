package singbox

// FIX2-N1 regression tests (deep-audit P1-1): route rules are split
// by SOURCE. Only raw routes from the local node config file
// (kcfg.CustomRoute) precede the private-range blocks; every
// panel-issued rule — raw nc.CustomRoutes and structured
// nc.CustomRouteRules alike — is emitted after the blocks, so the
// panel can no longer shadow the SSRF guard, while panel rules for
// public destinations keep working behind it.

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func fix2N1IndexOfOutbound(rules []M, outbound string, cidr string) int {
	for i, rule := range rules {
		if rule["outbound"] != outbound {
			continue
		}
		if cidr == "" {
			return i
		}
		cidrs, _ := rule["ip_cidr"].([]string)
		for _, c := range cidrs {
			if c == cidr {
				return i
			}
		}
	}
	return -1
}

func TestFIX2N1_PanelPrivateRulesAreBlockedByPrivateBlock(t *testing.T) {
	structured := []model.CustomRouteRule{{
		Name:   "panel-private-direct",
		Match:  model.RouteMatch{IPCIDRs: []string{"10.0.0.0/8"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	panelRaw := []map[string]any{
		{"ip_cidr": []string{"192.168.0.0/16"}, "outbound": "direct"},
	}
	route := buildRoutes(nil, structured, nil, panelRaw)
	rules := route["rules"].([]M)

	// Both private block rules precede every panel-issued rule.
	structuredIdx := fix2N1IndexOfOutbound(rules, "direct", "10.0.0.0/8")
	rawIdx := fix2N1IndexOfOutbound(rules, "direct", "192.168.0.0/16")
	if structuredIdx < 2 || rawIdx < 2 {
		t.Fatalf("panel rules must follow the 2 private blocks: structured at %d, raw at %d", structuredIdx, rawIdx)
	}

	// First-match evaluation: private destinations hit the block,
	// not the panel's direct rules.
	for _, ip := range []string{"10.0.0.5", "192.168.1.5"} {
		outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{ip: ip, network: "tcp", port: 443})
		if !ok || outbound != "block" {
			t.Errorf("panel private flow to %s: first outbound = %q (matched %v), want block", ip, outbound, ok)
		}
	}
}

func TestFIX2N1_LocalPrivateRuleStillPrecedesPrivateBlock(t *testing.T) {
	localRaw := []map[string]any{
		{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{8080}, "outbound": "direct"},
	}
	route := buildRoutes(nil, nil, localRaw, nil)
	rules := route["rules"].([]M)

	if idx := fix2N1IndexOfOutbound(rules, "direct", "127.0.0.1/32"); idx != 0 {
		t.Fatalf("local raw rule index = %d, want 0 (before the private blocks)", idx)
	}
	outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 8080})
	if !ok || outbound != "direct" {
		t.Fatalf("local allowlisted flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	// The local hatch is narrow: any other loopback port stays blocked.
	outbound, ok = fixN5FirstOutbound(rules, fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 9090})
	if !ok || outbound != "block" {
		t.Fatalf("non-allowlisted loopback flow: first outbound = %q (matched %v), want block", outbound, ok)
	}
}

func TestFIX2N1_PanelPublicRulesStillApplyAfterBlock(t *testing.T) {
	structured := []model.CustomRouteRule{{
		Name:   "panel-public-direct",
		Match:  model.RouteMatch{IPCIDRs: []string{"1.1.1.0/24"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	panelRaw := []map[string]any{
		{"domain": []string{"panel.example"}, "outbound": "direct"},
	}
	route := buildRoutes(nil, structured, nil, panelRaw)
	rules := route["rules"].([]M)

	// Panel raw keeps its original relative order ahead of the
	// structured panel rules, both behind the blocks.
	rawIdx := -1
	for i, rule := range rules {
		if domains, ok := rule["domain"].([]string); ok && len(domains) == 1 && domains[0] == "panel.example" {
			rawIdx = i
		}
	}
	structuredIdx := fix2N1IndexOfOutbound(rules, "direct", "1.1.1.0/24")
	if rawIdx < 2 || structuredIdx < 2 || rawIdx > structuredIdx {
		t.Fatalf("panel order after blocks: raw at %d, structured at %d, want 2 <= raw < structured", rawIdx, structuredIdx)
	}

	outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{domain: "panel.example", ip: "93.184.216.34", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("panel raw public flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	outbound, ok = fixN5FirstOutbound(rules, fixN5Flow{ip: "1.1.1.1", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("panel structured public flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
}
