package health

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

type fakeSource struct {
	instances []InstanceInfo
	legs      []LegTarget
	metering  time.Duration
	meteringOK bool
}

func (f *fakeSource) Instances() []InstanceInfo { return f.instances }
func (f *fakeSource) LegTargets() []LegTarget   { return f.legs }
func (f *fakeSource) MeteringAge() (time.Duration, bool) {
	return f.metering, f.meteringOK
}
func (f *fakeSource) CertDaysLeft() (int, bool) { return 42, true }
func (f *fakeSource) ClockOffset() (time.Duration, bool) {
	return 150 * time.Millisecond, true
}
func (f *fakeSource) DriftReason() string { return "" }

func TestCollectRoundTripAndGeneration(t *testing.T) {
	// M-13 semantics: an applied config alone is NOT liveness. With no
	// listen address there is no measurement: Alive=false, ConfigApplied=true.
	src := &fakeSource{instances: []InstanceInfo{{NodeID: 7, ConfigApplied: true, AppliedVersion: 3, ConfigRevision: 9}}}
	c := NewCollector(src, 5)
	reports := c.Collect()
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want 1", len(reports))
	}
	r := reports[0]
	// M-13-R1: no listen address -> Alive must be nil (UNKNOWN), never false.
	if r.Instance == nil || r.Instance.Generation != 5 || r.Instance.Alive != nil || !r.Instance.ConfigApplied {
		t.Fatalf("instance segment wrong: %+v", r.Instance)
	}
	// With a live loopback listener the same config measures Alive=true.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	src2 := &fakeSource{instances: []InstanceInfo{{NodeID: 8, ConfigApplied: true, ListenAddr: ln.Addr().String()}}}
	r2 := NewCollector(src2, 5).Collect()
	if len(r2) != 1 || r2[0].Instance == nil || r2[0].Instance.Alive == nil || !*r2[0].Instance.Alive {
		t.Fatalf("measured liveness missing: %+v", r2)
	}
	// No applied config -> measured false (kernel runs no inbound).
	src3 := &fakeSource{instances: []InstanceInfo{{NodeID: 9, ConfigApplied: false}}}
	r3 := NewCollector(src3, 5).Collect()
	if len(r3) != 1 || r3[0].Instance == nil || r3[0].Instance.Alive == nil || *r3[0].Instance.Alive {
		t.Fatalf("unapplied instance must be measured false: %+v", r3)
	}
	if r.MeteringAgeSec != nil {
		t.Fatalf("metering must be omitted when source reports unknown")
	}
	if r.CertDaysLeft == nil || *r.CertDaysLeft != 42 {
		t.Fatalf("cert segment missing")
	}
	body, err := Payload{MachineID: 1, Token: "x", Reports: reports}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var back Payload
	if err := json.Unmarshal(body, &back); err != nil {
		t.Fatal(err)
	}
	if back.Reports[0].Instance.Generation != 5 {
		t.Fatalf("round trip generation lost")
	}
}

func TestUDPDimensionSeparateFromTCP(t *testing.T) {
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	inst := InstanceInfo{NodeID: 1, ConfigApplied: true, ListenAddr: ln.LocalAddr().String(), UDP: true}
	lc := listenCheck(inst)
	if lc.TCPOk != nil {
		t.Fatalf("UDP inbound must not report a TCP dimension")
	}
	// A bound UDP socket that never replies: indeterminate, not false.
	if lc.UDPOk != nil && *lc.UDPOk {
		t.Fatalf("silent UDP must not be reported healthy")
	}
}

func TestLegConsecutiveFailsCountAndReset(t *testing.T) {
	// Unreachable target: closed loopback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	src := &fakeSource{legs: []LegTarget{{RuleCode: "RL1", TargetHost: "127.0.0.1", TargetPort: port, ExpectedPort: port}}}
	c := NewCollector(src, 1)
	for want := 1; want <= 3; want++ {
		reports := c.Collect()
		if reports[0].Leg == nil || reports[0].Leg.ConsecutiveFails != want {
			t.Fatalf("fails = %+v, want %d", reports[0].Leg, want)
		}
	}
	// Target comes up: counter resets.
	up, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", intStr(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	reports := c.Collect()
	if !reports[0].Leg.OK || reports[0].Leg.ConsecutiveFails != 0 {
		t.Fatalf("leg should recover and reset: %+v", reports[0].Leg)
	}
	if reports[0].Leg.RTTMs == nil {
		t.Fatalf("RTT must be reported on success")
	}
}

func TestClassifyDrift(t *testing.T) {
	cases := []struct {
		exp, app int
		err      string
		partial  bool
		want     string
	}{
		{3, 3, "", false, ""},
		{3, 2, "", false, "version_behind"},
		{3, 3, "boom", false, "apply_error"},
		{3, 3, "", true, "partial_apply"},
		{3, 4, "", false, "hash_mismatch"},
	}
	for _, tc := range cases {
		if got := ClassifyDrift(tc.exp, tc.app, tc.err, tc.partial); got != tc.want {
			t.Fatalf("ClassifyDrift(%d,%d,%q,%v) = %q, want %q", tc.exp, tc.app, tc.err, tc.partial, got, tc.want)
		}
	}
}

func TestNextGenerationIncrements(t *testing.T) {
	dir := t.TempDir()
	if g := NextGeneration(dir); g != 1 {
		t.Fatalf("first generation = %d, want 1", g)
	}
	if g := NextGeneration(dir); g != 2 {
		t.Fatalf("second generation = %d, want 2", g)
	}
}
