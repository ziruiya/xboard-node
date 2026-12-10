package config

// Log3Config controls the independent LOG-3 destination evidence ring.
// Disabled is the A/B test switch: it makes no LOG-3 allocation or record.
type Log3Config struct {
	Disabled         bool   `yaml:"disabled"`
	DataDir          string `yaml:"data_dir"`
	PollEverySeconds int    `yaml:"poll_every_seconds"`
	// BrowseLogExport enables the hourly BrowseLog exporter (design
	// SS5). Default off; enable only on nodes whose destinations are
	// observable (the SS4.1 whitelist lives in the panel config --
	// both gates must agree for data to flow).
	BrowseLogExport bool `yaml:"browse_log_export"`
	// BrowseLogHits is the local default for the panel's
	// log3.browse_log_hits switch; nil means on. Once the panel has
	// answered a batch, its reported mode wins and is persisted in
	// the exporter state file.
	BrowseLogHits *bool `yaml:"browse_log_hits"`
}
