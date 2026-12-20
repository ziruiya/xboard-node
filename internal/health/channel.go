package health

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/jitter"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

const ingestPath = "/api/v2/diagnostics/health/ingest"

// Channel posts health payloads to the panel every interval.
// Fail-safe by design: send errors are logged and dropped; Run never
// returns an error to the caller and never blocks the data plane.
type Channel struct {
	endpoint string
	token    string
	machine  int
	client   *http.Client
	interval time.Duration
}

func NewChannel(baseURL, token string, machine int) (*Channel, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || machine <= 0 || len(token) == 0 || len(token) > 255 {
		return nil, errors.New("invalid autoheal health endpoint or credentials")
	}
	u.Path, u.RawPath = ingestPath, ""
	return &Channel{
		endpoint: u.String(), token: token, machine: machine,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConns: 1},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		interval: 60 * time.Second,
	}, nil
}

// Run collects and posts until ctx ends. Per-signal cadences finer than
// the 60s post interval (leg 30s) are carried by the collector's
// consecutive-failure counters; cert/clock values refresh every post and
// the panel judges freshness from observed_at per signal class.
func (c *Channel) Run(ctx context.Context, col *Collector) {
	c.post(ctx, col) // immediate first report
	t := jitter.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.post(ctx, col)
		}
	}
}

func (c *Channel) post(ctx context.Context, col *Collector) {
	defer func() {
		if r := recover(); r != nil {
			nlog.Core().Warn("autoheal health collect panic recovered; heartbeat unaffected")
		}
	}()
	payload := Payload{MachineID: c.machine, Token: c.token, Reports: col.Collect()}
	body, err := payload.Marshal()
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	httpua.Apply(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		nlog.Core().Debug("autoheal health post failed", "error", err.Error())
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		nlog.Core().Debug("autoheal health post rejected", "status", resp.StatusCode)
	}
}
