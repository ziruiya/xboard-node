// Package health implements the agent side of SB-AUTOHEAL H0
// (SB-HEALTH-DESIGN v1.2 section 1.2): a health-report segment carried to
// the panel on a machine-authenticated channel. H0 is REPORT ONLY: this
// package never restarts, reconfigures or otherwise touches the data plane,
// and a collection failure never blocks the heartbeat or the node service.
package health

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// InstanceState is the per-inbound liveness segment. Alive is a MEASURED
// value (loopback protocol check), never "a config exists" (M-13).
type InstanceState struct {
	// Alive is TRI-STATE (M-13-R1): nil = UNKNOWN (no measurement could
	// be made - indeterminate UDP, no listen address, protocol check not
	// applicable). It is never compressed to false: an unmeasured
	// instance is not a dead instance.
	Alive          *bool  `json:"alive"`
	ConfigApplied  bool   `json:"config_applied"`
	AppliedVersion int    `json:"applied_version,omitempty"`
	ApplyError     string `json:"apply_error,omitempty"`
	Generation     uint64 `json:"generation"`
	ConfigRevision int    `json:"config_revision,omitempty"`
}

// ListenCheck is the per-inbound loopback protocol-level check.
// UDP is a SEPARATE dimension: TCP success never implies UDP health.
type ListenCheck struct {
	TCPOk *bool `json:"tcp_ok"`
	UDPOk *bool `json:"udp_ok"` // nil = indeterminate, never fabricated
}

// LegCheck is the per-relay-rule probe toward the landing target.
type LegCheck struct {
	OK               bool `json:"ok"`
	// ProbeKind states honestly what was measured: a TCP connect to the
	// landing target, not a protocol handshake (M-13).
	ProbeKind        string `json:"probe_kind"`
	RTTMs            *int `json:"rtt_ms"`
	ConsecutiveFails int  `json:"consecutive_fails"`
	TargetPort       int  `json:"target_port"`
	ExpectedPort     int  `json:"expected_target_port"`
}

// Resource is a best-effort /proc snapshot. Unmeasurable fields stay nil.
type Resource struct {
	FDUseRatio     *float64 `json:"fd_use_ratio"`
	MemUseRatio    *float64 `json:"mem_use_ratio"`
	CPULoad1       *float64 `json:"cpu_load1"`
	DiskUseRatio   *float64 `json:"disk_use_ratio"`
	InodeUseRatio  *float64 `json:"inode_use_ratio"`
	OOMKills       *uint64  `json:"oom_kills"`
	TCPRetransSegs *uint64  `json:"tcp_retrans_segs"`
	TCPListenDrop  *uint64  `json:"tcp_listen_drops"`
	UDPInErrors    *uint64  `json:"udp_in_errors"`
}

// NodeReport is one report row of the panel contract
// (docs/autoheal-h0-schema.md in the panel repo).
type NodeReport struct {
	NodeID            int            `json:"node_id,omitempty"`
	RelayRuleID       string         `json:"relay_rule_id,omitempty"`
	ObservedAt        time.Time      `json:"observed_at"`
	Instance          *InstanceState `json:"instance,omitempty"`
	Listen            *ListenCheck   `json:"listen,omitempty"`
	Leg               *LegCheck      `json:"leg,omitempty"`
	MeteringAgeSec    *int           `json:"metering_age_seconds,omitempty"`
	Resource          *Resource      `json:"resource,omitempty"`
	ClockOffsetMs     *int           `json:"clock_offset_ms,omitempty"`
	CertDaysLeft      *int           `json:"cert_days_left,omitempty"`
	ConfigDriftReason string         `json:"config_drift_reason,omitempty"`
}

// Payload is the ingest body for /api/v2/diagnostics/autoheal/ingest.
type Payload struct {
	MachineID int          `json:"machine_id"`
	Token     string       `json:"token"`
	Reports   []NodeReport `json:"reports"`
}

func (p Payload) Marshal() ([]byte, error) { return json.Marshal(p) }

// Registry collects per-node instance providers from node services.
// A provider returns the node's current instance info; ok=false removes
// the node from this cycle (never reported as dead on a stale read).
type Registry struct {
	mu        sync.RWMutex
	providers map[int]func() (InstanceInfo, bool)
}

func NewRegistry() *Registry { return &Registry{providers: map[int]func() (InstanceInfo, bool){}} }

func (r *Registry) Register(nodeID int, fn func() (InstanceInfo, bool)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[nodeID] = fn
}

func (r *Registry) Unregister(nodeID int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.providers, nodeID)
}

func (r *Registry) Instances() []InstanceInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]InstanceInfo, 0, len(r.providers))
	for _, fn := range r.providers {
		if info, ok := fn(); ok {
			out = append(out, info)
		}
	}
	return out
}

// LegTarget is one relay rule's effective target, from the relay manager.
type LegTarget struct {
	RuleCode     string
	TargetHost   string // resolved/effective target address
	TargetPort   int    // effective port
	ExpectedHost string
	ExpectedPort int
}

// Source supplies live agent state to the collector. All methods must be
// cheap and non-blocking; the collector tolerates errors per section.
type Source interface {
	Instances() []InstanceInfo
	LegTargets() []LegTarget
	MeteringAge() (time.Duration, bool) // false = unknown, report omitted
	CertDaysLeft() (int, bool)
	ClockOffset() (time.Duration, bool)
	DriftReason() string
}

// InstanceInfo describes one inbound instance for collection.
type InstanceInfo struct {
	NodeID         int
	// ConfigApplied: the kernel accepted a config for this node. This is
	// NOT liveness; the collector derives Alive from the loopback check.
	ConfigApplied  bool
	AppliedVersion int
	ApplyError     string
	ConfigRevision int
	ListenAddr     string // loopback-reachable host:port of the inbound
	TLS            bool   // loopback check performs a TLS handshake
	UDP            bool   // inbound is UDP-based (hysteria/tuic): UDP dimension applies
}

// Collector assembles reports. Safe for concurrent use.
type Collector struct {
	src        Source
	generation uint64
	legFails   map[string]int
	mu         sync.Mutex
	now        func() time.Time
}

func NewCollector(src Source, generation uint64) *Collector {
	return &Collector{src: src, generation: generation, legFails: map[string]int{}, now: time.Now}
}

func (c *Collector) Generation() uint64 { return c.generation }

// Collect builds the full report set. A failing section is omitted, never
// fabricated; Collect itself only errors if nothing at all could be built.
func (c *Collector) Collect() []NodeReport {
	now := c.now().UTC()
	var reports []NodeReport
	res := readResource()
	var metering *int
	if age, ok := c.src.MeteringAge(); ok {
		s := int(age.Seconds())
		metering = &s
	}
	var clock *int
	if off, ok := c.src.ClockOffset(); ok {
		ms := int(off.Milliseconds())
		clock = &ms
	}
	var cert *int
	if days, ok := c.src.CertDaysLeft(); ok {
		cert = &days
	}
	drift := c.src.DriftReason()

	for _, inst := range c.src.Instances() {
		var listen *ListenCheck
		if inst.ListenAddr != "" {
			listen = listenCheck(inst)
		}
		// Measured liveness (M-13-R1 tri-state): with no applied config
		// the kernel provably runs no inbound -> measured false. With a
		// config, Alive comes ONLY from a determinate loopback check;
		// indeterminate dimensions leave it nil (UNKNOWN).
		var alive *bool
		if !inst.ConfigApplied {
			f := false
			alive = &f
		} else if listen != nil {
			if listen.TCPOk != nil {
				alive = listen.TCPOk
			} else if listen.UDPOk != nil {
				alive = listen.UDPOk
			}
		}
		rep := NodeReport{
			NodeID: inst.NodeID, ObservedAt: now,
			Instance: &InstanceState{
				Alive: alive, ConfigApplied: inst.ConfigApplied,
				AppliedVersion: inst.AppliedVersion,
				ApplyError: inst.ApplyError, Generation: c.generation,
				ConfigRevision: inst.ConfigRevision,
			},
			Listen:   listen,
			Resource: res, MeteringAgeSec: metering, ClockOffsetMs: clock,
			CertDaysLeft: cert, ConfigDriftReason: drift,
		}
		reports = append(reports, rep)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	for _, leg := range c.src.LegTargets() {
		lc := probeLeg(leg)
		// Failure identity (M-13-R1): rule AND its current target. When
		// the target changes, the counter starts a new identity instead
		// of accumulating against a different endpoint.
		legKey := leg.RuleCode + "|" + leg.TargetHost + ":" + intStr(leg.TargetPort)
		if lc.OK {
			c.legFails[legKey] = 0
		} else {
			c.legFails[legKey]++
		}
		lc.ConsecutiveFails = c.legFails[legKey]
		reports = append(reports, NodeReport{
			RelayRuleID: leg.RuleCode, ObservedAt: now, Leg: lc,
			Resource: res, ClockOffsetMs: clock,
		})
	}
	if len(reports) == 0 {
		// Machine-level row so panel seen-age/resource still flow.
		reports = append(reports, NodeReport{
			ObservedAt: now, Resource: res, MeteringAgeSec: metering,
			ClockOffsetMs: clock, CertDaysLeft: cert, ConfigDriftReason: drift,
		})
	}
	return reports
}

// NextGeneration reads, increments and persists the process generation
// counter (design 1.2: process start generation, reported with instance
// state). A corrupt/missing file starts at 1.
func NextGeneration(stateDir string) uint64 {
	path := filepath.Join(stateDir, "autoheal-generation")
	var cur uint64
	if raw, err := os.ReadFile(path); err == nil {
		if v, err := strconv.ParseUint(string(raw), 10, 64); err == nil {
			cur = v
		}
	}
	next := cur + 1
	_ = os.WriteFile(path, []byte(strconv.FormatUint(next, 10)), 0o600)
	return next
}

// ClassifyDrift maps an applied-vs-expected comparison to the design 1.2
// config_drift_reason classes.
func ClassifyDrift(expected, applied int, applyError string, partial bool) string {
	switch {
	case expected == applied && applyError == "" && !partial:
		return ""
	case applyError != "":
		return "apply_error"
	case partial:
		return "partial_apply"
	case expected > applied:
		return "version_behind"
	default:
		return "hash_mismatch"
	}
}
