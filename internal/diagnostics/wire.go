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
