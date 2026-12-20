package singbox

// FIX-N5 regression tests (findings F-N-12-4, F-N-12-9, F-N-12-10,
// F-N-12-11, F-N-12-19):
//   - a custom route rule's match dimensions combine with AND semantics
//     (one combined sing-box rule), never as independent OR rules;
//   - the private-range block rules precede every custom rule, so a
//     network=tcp custom rule cannot route private destinations direct;
//   - the TCP zero-copy CountFunc records destlog bytes exactly once;
//   - the UDP zero-copy CountFuncs count upload/download in the right
//     direction and record destlog bytes exactly once.

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/log3"
	"github.com/cedar2025/xboard-node/internal/model"
)

type fixN5Flow struct {
	domain  string
	ip      string
	port    int
	network string
	srcIP   string
	srcPort int
}

func fixN5IPInCIDRs(ip string, cidrs []string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, c := range cidrs {
		_, network, err := net.ParseCIDR(c)
		if err == nil && network.Contains(parsed) {
			return true
		}
	}
	return false
}

func fixN5PortIn(port int, ports []int, ranges []string) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	for _, r := range ranges {
		parts := strings.SplitN(r, ":", 2)
		if len(parts) != 2 {
			continue
		}
		lo, err1 := strconv.Atoi(parts[0])
		hi, err2 := strconv.Atoi(parts[1])
		if err1 == nil && err2 == nil && port >= lo && port <= hi {
			return true
		}
	}
	return false
}

// fixN5RuleMatches mirrors sing-box route evaluation for the field
// shapes buildRoutes emits: every field present in a rule must match
// (AND); absent fields impose no condition.
func fixN5RuleMatches(rule M, f fixN5Flow) bool {
	if v, ok := rule["domain"].([]string); ok {
		found := false
		for _, d := range v {
			if f.domain == d {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if v, ok := rule["domain_suffix"].([]string); ok {
		found := false
		for _, s := range v {
			if f.domain == s || strings.HasSuffix(f.domain, "."+s) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if v, ok := rule["ip_cidr"].([]string); ok {
		if f.ip == "" || !fixN5IPInCIDRs(f.ip, v) {
			return false
		}
	}
	if v, ok := rule["network"].([]string); ok {
		found := false
		for _, n := range v {
			if f.network == n {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if _, hasPort := rule["port"]; hasPort {
		ports, _ := rule["port"].([]int)
		ranges, _ := rule["port_range"].([]string)
		if !fixN5PortIn(f.port, ports, ranges) {
			return false
		}
	} else if v, ok := rule["port_range"].([]string); ok {
		if !fixN5PortIn(f.port, nil, v) {
			return false
		}
	}
	if v, ok := rule["source_ip_cidr"].([]string); ok {
		if f.srcIP == "" || !fixN5IPInCIDRs(f.srcIP, v) {
			return false
		}
	}
	if _, hasPort := rule["source_port"]; hasPort {
		ports, _ := rule["source_port"].([]int)
		ranges, _ := rule["source_port_range"].([]string)
		if !fixN5PortIn(f.srcPort, ports, ranges) {
			return false
		}
	} else if v, ok := rule["source_port_range"].([]string); ok {
		if !fixN5PortIn(f.srcPort, nil, v) {
			return false
		}
	}
	return true
}

// fixN5FirstOutbound returns the outbound of the first rule (in
// generated order) that matches the flow, mirroring sing-box's
// first-match route evaluation.
func fixN5FirstOutbound(rules []M, f fixN5Flow) (string, bool) {
	for _, rule := range rules {
		outbound, ok := rule["outbound"].(string)
		if !ok {
			continue // action-only rules (sniff/resolve) carry no outbound
		}
		if fixN5RuleMatches(rule, f) {
			return outbound, true
		}
	}
	return "", false
}

func TestFIXN5_NetworkOnlyCustomRuleCannotBypassPrivateBlock(t *testing.T) {
	custom := []model.CustomRouteRule{{
		Name:   "all-tcp-direct",
		Match:  model.RouteMatch{Networks: []string{"tcp"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutes(nil, custom, nil, nil)
	rules := route["rules"].([]M)
	if len(rules) != 3 {
		t.Fatalf("rules count: got %d, want 3 (2 private blocks + 1 combined custom rule)", len(rules))
	}

	// Private destinations over TCP hit the block rules first, even
	// though the custom rule would match them on network alone.
	for _, ip := range []string{"10.0.0.5", "172.16.0.9", "192.168.1.10", "127.0.0.1", "fd00::1", "::1"} {
		outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{ip: ip, network: "tcp", port: 443})
		if !ok || outbound != "block" {
			t.Errorf("private flow to %s: first outbound = %q (matched %v), want block", ip, outbound, ok)
		}
	}
	// The same custom rule still applies to public destinations.
	outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{ip: "1.1.1.1", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("public TCP flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
}

func TestFIXN5_CustomRuleMatchDimensionsAreANDed(t *testing.T) {
	custom := []model.CustomRouteRule{{
		Name: "example-tcp-443",
		Match: model.RouteMatch{
			Domains:  []string{"example.com"},
			Networks: []string{"tcp"},
			Ports:    []string{"443"},
		},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutes(nil, custom, nil, nil)
	rules := route["rules"].([]M)
	if len(rules) != 3 {
		t.Fatalf("rules count: got %d, want 3 (2 private blocks + 1 combined custom rule)", len(rules))
	}

	// All dimensions satisfied -> the custom rule applies.
	outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{domain: "example.com", ip: "93.184.216.34", network: "tcp", port: 443})
	if !ok || outbound != "direct" {
		t.Fatalf("fully matching flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	// Any single dimension failing -> the custom rule must NOT apply
	// (before the fix each dimension was its own OR rule, so e.g. the
	// network=tcp fragment alone redirected every TCP flow).
	for name, f := range map[string]fixN5Flow{
		"wrong network": {domain: "example.com", ip: "93.184.216.34", network: "udp", port: 443},
		"wrong port":    {domain: "example.com", ip: "93.184.216.34", network: "tcp", port: 80},
		"wrong domain":  {domain: "other.example", ip: "93.184.216.34", network: "tcp", port: 443},
	} {
		if outbound, ok := fixN5FirstOutbound(rules, f); ok && outbound == "direct" {
			t.Errorf("%s: custom rule applied (outbound direct), want no match", name)
		}
	}
}

func TestFIXN5_UDPPacketZeroCopyDirection(t *testing.T) {
	tracker := NewConnTracker(0)
	us := &userStats{userTraffic: &userTraffic{}}
	pc := &trackedPacketConn{
		tracker: tracker,
		us:      us,
		ctx:     context.Background(),
	}

	_, readers := pc.UnwrapPacketReader()
	if len(readers) != 1 {
		t.Fatalf("UnwrapPacketReader returned %d count funcs, want 1", len(readers))
	}
	readers[0](100) // reading from the inbound = user upload
	if got := us.upload.Load(); got != 100 {
		t.Errorf("after packet read: upload = %d, want 100", got)
	}
	if got := us.download.Load(); got != 0 {
		t.Errorf("after packet read: download = %d, want 0", got)
	}

	_, writers := pc.UnwrapPacketWriter()
	if len(writers) != 1 {
		t.Fatalf("UnwrapPacketWriter returned %d count funcs, want 1", len(writers))
	}
	writers[0](250) // writing to the inbound = user download
	if got := us.download.Load(); got != 250 {
		t.Errorf("after packet write: download = %d, want 250", got)
	}
	if got := us.upload.Load(); got != 100 {
		t.Errorf("after packet write: upload = %d, want 100 (unchanged)", got)
	}
}

func TestFIXN5_DestlogBytesCountedExactlyOnce(t *testing.T) {
	ring, err := log3.NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatalf("NewRing: %v", err)
	}
	agg := log3.NewAggregator(ring, 1, 1)
	tracker := NewConnTracker(0)
	tracker.destlog = agg
	obs := log3.Observation{
		Window:          time.Now(),
		UserID:          7,
		DestDomain:      "example.com",
		DestPort:        443,
		FactSource:      "requested_domain",
		EvidenceQuality: 1,
	}

	// TCP zero-copy path: 100 up + 40 down.
	tc := &trackedConn{
		tracker: tracker,
		us:      &userStats{userTraffic: &userTraffic{}},
		log3Obs: obs,
		ctx:     context.Background(),
	}
	var tcpCounter atomic.Int64
	tc.makeCountFunc(&tcpCounter, true)(100)
	tc.makeCountFunc(&tcpCounter, false)(40)

	// UDP zero-copy path: 50 up (must be recorded, exactly once).
	pc := &trackedPacketConn{
		tracker: tracker,
		us:      &userStats{userTraffic: &userTraffic{}},
		log3Obs: obs,
		ctx:     context.Background(),
	}
	var udpCounter atomic.Int64
	pc.makeCountFunc(&udpCounter, true)(50)

	if err := agg.Flush(); err != nil {
		t.Fatalf("Aggregator.Flush: %v", err)
	}
	rows, err := ring.ReadSlice([]int{7}, time.Now().Add(-2*time.Hour), time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatalf("Ring.ReadSlice: %v", err)
	}
	var up, down int64
	for _, row := range rows {
		up += row.BytesUp
		down += row.BytesDown
	}
	if up != 150 {
		t.Errorf("destlog BytesUp total = %d, want 150 (100 TCP + 50 UDP, each counted once)", up)
	}
	if down != 40 {
		t.Errorf("destlog BytesDown total = %d, want 40", down)
	}
}

func TestFIXN5_RawEscapeHatchStillOverridesPrivateBlock(t *testing.T) {
	// Raw LOCAL routes are the operator escape hatch: a narrow raw
	// rule from the local node config may deliberately allow one
	// specific private target (the behaviour TestEmptyAuthInbound
	// relies on). Panel-issued rules, raw or structured, get no such
	// precedence (see the tests above and fix2_n1_test.go).
	raw := []map[string]any{{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{8080}, "outbound": "direct"}}
	route := buildRoutes(nil, nil, raw, nil)
	rules := route["rules"].([]M)
	outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 8080})
	if !ok || outbound != "direct" {
		t.Fatalf("raw escape hatch flow: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	// Any other private destination stays blocked.
	outbound, ok = fixN5FirstOutbound(rules, fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 9090})
	if !ok || outbound != "block" {
		t.Fatalf("non-allowlisted loopback flow: first outbound = %q (matched %v), want block", outbound, ok)
	}
}
