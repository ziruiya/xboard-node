package xray

// FIX2-N1 regression tests (deep-audit P1-1): routing rules are
// split by SOURCE. Only raw routes from the local node config file
// (kcfg.CustomRoute) precede the private-range block; every
// panel-issued rule — raw nc.CustomRoutes and structured
// nc.CustomRouteRules alike — is emitted after the block, so the
// panel can no longer shadow the SSRF guard, while panel rules for
// public destinations keep working behind it.

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

// fix2N1IPMatches mirrors Xray field-rule evaluation for the ip/port
// shapes these tests emit: every field present must match (AND).
func fix2N1IPMatches(rule M, ip string, port int) bool {
	if _, hasDomain := rule["domain"]; hasDomain {
		return false // an IP flow carries no domain here
	}
	if v, ok := rule["ip"].([]string); ok {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			return false
		}
		found := false
		for _, c := range v {
			if _, network, err := net.ParseCIDR(c); err == nil && network.Contains(parsed) {
				found = true
			}
			if c == ip {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if v, ok := rule["port"].(string); ok && v != "" {
		found := false
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if lo, hi, ok := strings.Cut(part, "-"); ok {
				loN, err1 := strconv.Atoi(lo)
				hiN, err2 := strconv.Atoi(hi)
				if err1 == nil && err2 == nil && port >= loN && port <= hiN {
					found = true
				}
			} else if n, err := strconv.Atoi(part); err == nil && n == port {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func fix2N1FirstOutboundForIP(rules []M, ip string, port int) (string, bool) {
	for _, rule := range rules {
		outbound, ok := rule["outboundTag"].(string)
		if !ok {
			continue
		}
		if fix2N1IPMatches(rule, ip, port) {
			return outbound, true
		}
	}
	return "", false
}

func fix2N1BlockIndex(rules []M) int {
	for i, rule := range rules {
		if rule["outboundTag"] != "block" {
			continue
		}
		ips, _ := rule["ip"].([]string)
		for _, c := range ips {
			if c == "10.0.0.0/8" {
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
		{"type": "field", "ip": []string{"192.168.0.0/16"}, "outboundTag": "direct"},
	}
	routing := buildRouting(nil, structured, nil, panelRaw)
	rules := routing["rules"].([]M)

	blockIdx := fix2N1BlockIndex(rules)
	if blockIdx < 0 {
		t.Fatal("private block rule not found")
	}
	for i, rule := range rules {
		if rule["outboundTag"] == "direct" && i < blockIdx {
			t.Fatalf("panel direct rule at index %d precedes the private block at %d", i, blockIdx)
		}
	}
	for _, ip := range []string{"10.0.0.5", "192.168.1.5"} {
		outbound, ok := fix2N1FirstOutboundForIP(rules, ip, 443)
		if !ok || outbound != "block" {
			t.Errorf("panel private flow to %s: first outbound = %q (matched %v), want block", ip, outbound, ok)
		}
	}
}

func TestFIX2N1_LocalPrivateRuleStillPrecedesPrivateBlock(t *testing.T) {
	localRaw := []map[string]any{
		{"type": "field", "ip": []string{"127.0.0.1/32"}, "port": "8080", "outboundTag": "direct"},
	}
	routing := buildRouting(nil, nil, localRaw, nil)
	rules := routing["rules"].([]M)

	blockIdx := fix2N1BlockIndex(rules)
	if blockIdx != 1 {
		t.Fatalf("private block index = %d, want 1 (only the local raw rule precedes it)", blockIdx)
	}
	outbound, ok := fix2N1FirstOutboundForIP(rules, "127.0.0.1", 8080)
	if !ok || outbound != "direct" {
		t.Fatalf("local allowlisted flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	outbound, ok = fix2N1FirstOutboundForIP(rules, "127.0.0.1", 9090)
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
		{"type": "field", "ip": []string{"8.8.8.0/24"}, "outboundTag": "direct"},
	}
	routing := buildRouting(nil, structured, nil, panelRaw)
	rules := routing["rules"].([]M)

	blockIdx := fix2N1BlockIndex(rules)
	if blockIdx != 0 {
		t.Fatalf("private block index = %d, want 0 (no local rules in this config)", blockIdx)
	}
	// Structured panel rules keep their original relative order
	// ahead of raw panel rules, both behind the block.
	structuredIdx, rawIdx := -1, -1
	for i, rule := range rules {
		ips, _ := rule["ip"].([]string)
		for _, c := range ips {
			if c == "1.1.1.0/24" {
				structuredIdx = i
			}
			if c == "8.8.8.0/24" {
				rawIdx = i
			}
		}
	}
	if structuredIdx < 1 || rawIdx < 1 || structuredIdx > rawIdx {
		t.Fatalf("panel order after block: structured at %d, raw at %d, want 1 <= structured < raw", structuredIdx, rawIdx)
	}

	outbound, ok := fix2N1FirstOutboundForIP(rules, "1.1.1.1", 443)
	if !ok || outbound != "direct" {
		t.Fatalf("panel structured public flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	outbound, ok = fix2N1FirstOutboundForIP(rules, "8.8.8.8", 443)
	if !ok || outbound != "direct" {
		t.Fatalf("panel raw public flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
}
