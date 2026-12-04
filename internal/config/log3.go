package config

// Log3Config controls the independent LOG-3 destination evidence ring.
// Disabled is the A/B test switch: it makes no LOG-3 allocation or record.
type Log3Config struct {
	Disabled         bool   `yaml:"disabled"`
	DataDir          string `yaml:"data_dir"`
	PollEverySeconds int    `yaml:"poll_every_seconds"`
}
