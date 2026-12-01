package diagnostics

import "time"

const windowSize = 5 * time.Minute

type Report struct {
	Type                string        `json:"type"`
	MachineID           int           `json:"machine_id"`
	Token               string        `json:"token"`
	NodeID              int           `json:"node_id"`
	Generation          uint64        `json:"agent_generation"`
	Start               time.Time     `json:"window_start_utc"`
	End                 time.Time     `json:"window_end_utc"`
	Dropped             uint64        `json:"dropped_total"`
	ObservedConnections uint64        `json:"observed_connections"`
	Users               []UserRow     `json:"user_node_rows"`
	Auth                []AuthRow     `json:"node_auth_rows"`
	Categories          []CategoryRow `json:"category_rows"`
}

// ForensicReport is the IF-06 forensic envelope. Estimates leave the
// process; their source sketches and the per-window salt stay in memory.
type ForensicReport struct {
	Type                         string    `json:"type"`
	MachineID                    int       `json:"machine_id"`
	Token                        string    `json:"token"`
	NodeID                       int       `json:"node_id"`
	Generation                   uint64    `json:"agent_generation"`
	Start                        time.Time `json:"window_start_utc"`
	End                          time.Time `json:"window_end_utc"`
	ShardIndex                   int       `json:"shard_index"`
	ShardTotal                   int       `json:"shard_total"`
	Dropped                      uint64    `json:"dropped_total"`
	DroppedCounterBaseUnverified *bool     `json:"dropped_counter_base_unverified,omitempty"`
	ObservedConnections          uint64    `json:"observed_connections"`
	ClockOffsetMS                *int64    `json:"clock_offset_ms,omitempty"`
	ClockSyncState               *string   `json:"clock_sync_state,omitempty"`
	SketchOverflowUsers          uint64    `json:"sketch_overflow_users"`
	SketchOverflowSaturated      bool      `json:"sketch_overflow_saturated"`
	// carried_domain_unattributed_sessions counts carried domain sessions
	// whose salted domain identity cannot be re-derived in the new window.
	CarriedDomainUnattributedSessions uint64        `json:"carried_domain_unattributed_sessions"`
	Rows                              []ForensicRow `json:"forensic_rows"`
}

type ForensicRow struct {
	UserID                   int      `json:"user_id"`
	DomainTargetSessions     uint64   `json:"domain_target_sessions"`
	DestIPEstV4              *uint64  `json:"dest_ip_est_v4,omitempty"`
	DestIPEstV6              *uint64  `json:"dest_ip_est_v6,omitempty"`
	DestPrefixEstV4          *uint64  `json:"dest_prefix_est_v4,omitempty"`
	DestPrefixEstV6          *uint64  `json:"dest_prefix_est_v6,omitempty"`
	DestPortEst              *uint64  `json:"dest_port_est,omitempty"`
	DestTop1Share            *float64 `json:"dest_top1_share,omitempty"`
	DestTop5Share            *float64 `json:"dest_top5_share,omitempty"`
	PortWeb                  uint64   `json:"port_web"`
	PortDNS                  uint64   `json:"port_dns"`
	PortMail                 uint64   `json:"port_mail"`
	PortOtherLow             uint64   `json:"port_other_low"`
	PortHigh                 uint64   `json:"port_high"`
	PortUDPOther             uint64   `json:"port_udp_other"`
	TaxonomyDialFail         uint64   `json:"taxonomy_dial_fail"`
	TaxonomyPolicyClose      uint64   `json:"taxonomy_policy_close"`
	TaxonomyEstablishedClose uint64   `json:"taxonomy_established_close_undifferentiated"`
}

type PortCategoryCounts struct {
	Web      uint64 `json:"web"`
	DNS      uint64 `json:"dns"`
	Mail     uint64 `json:"mail"`
	OtherLow uint64 `json:"other_low"`
	High     uint64 `json:"high"`
	UDPOther uint64 `json:"udp_other"`
}

type UserRow struct {
	UserID            int     `json:"user_id"`
	Opened            uint64  `json:"connections_opened"`
	Closed            uint64  `json:"connections_closed"`
	Peak              int     `json:"active_peak"`
	Average           float64 `json:"active_average"`
	Up                uint64  `json:"bytes_up"`
	Down              uint64  `json:"bytes_down"`
	Short             uint64  `json:"short_connection_count"`
	Errors            uint64  `json:"connect_error_count"`
	Seconds           int     `json:"observed_seconds"`
	Quality           string  `json:"sample_quality"`
	ConcurrentSources int     `json:"concurrent_source_count"`
	DistinctSources   int     `json:"distinct_client_ip_count"`
	Churn             int     `json:"client_ip_churn_count"`
}

type AuthRow struct {
	Protocol string `json:"inbound_protocol"`
	Result   string `json:"result_class"`
	Rejected uint64 `json:"auth_rejected_count"`
	Total    uint64 `json:"connections_total"`
}

type CategoryRow struct {
	Category    string `json:"category"`
	Connections uint64 `json:"connections"`
	Up          uint64 `json:"bytes_up"`
	Down        uint64 `json:"bytes_down"`
	Users       int    `json:"active_users_estimate"`
	ASNVersion  int    `json:"asn_table_version"`
}
