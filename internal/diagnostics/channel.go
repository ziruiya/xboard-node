package diagnostics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"
)

const (
	ingestPath   = "/api/v2/diagnostics/log1/ingest"
	maxBody      = 4 << 20
	maxCounter   = (1 << 53) - 1
	queueSize    = 8
	sendInterval = 10 * time.Second
)

type Channel struct {
	endpoint, token, state string
	machine                int
	client                 *http.Client
	queue                  chan Report
	drops                  atomic.Uint64
	persisted              uint64
}

func NewChannel(baseURL, token, stateDir string, machine int) (*Channel, error) {
	url, err := url.Parse(baseURL)
	if err != nil || url.Scheme != "https" || url.Hostname() == "" || url.User != nil ||
		url.RawQuery != "" || url.Fragment != "" || machine <= 0 || machine > 2147483647 ||
		len(token) == 0 || len(token) > 255 || stateDir == "" {
		return nil, errors.New("invalid machine diagnostic endpoint, credentials or state directory")
	}
	url.Path, url.RawPath = ingestPath, ""
	transport := &http.Transport{MaxIdleConns: 1, IdleConnTimeout: time.Minute}
	c := &Channel{endpoint: url.String(), token: token, machine: machine,
		state: filepath.Join(stateDir, "diag-m1-dropped-"+strconv.Itoa(machine)),
		queue: make(chan Report, queueSize),
		client: &http.Client{Transport: transport, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	raw, err := os.ReadFile(c.state)
	switch {
	case err == nil:
		value, parseErr := strconv.ParseUint(string(raw), 10, 64)
		if parseErr != nil || value > maxCounter {
			return nil, errors.New("invalid diagnostic drop state")
		}
		c.drops.Store(value)
		c.persisted = value
	case !errors.Is(err, os.ErrNotExist):
		return nil, errors.New("cannot read diagnostic drop state")
	}
	return c, nil
}

func (c *Channel) drop() {
	for {
		previous := c.drops.Load()
		if previous == maxCounter || c.drops.CompareAndSwap(previous, previous+1) {
			return
		}
	}
}

func (c *Channel) enqueue(r Report) {
	if len(r.Users) > 5000 {
		c.drop()
		return
	}
	select {
	case c.queue <- r:
	default:
		c.drop()
	}
}

// Run owns delivery and persistence. Producers only interact with the
// bounded report channel and the atomic counter.
func (c *Channel) Run(ctx context.Context) {
	defer c.client.CloseIdleConnections()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var pending *Report
	var next time.Time
	defer func() {
		if pending != nil {
			c.drop()
		}
		for len(c.queue) > 0 {
			<-c.queue
			c.drop()
		}
		_ = c.persist()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if c.persist() != nil || now.Before(next) {
				continue
			}
			if pending == nil {
				select {
				case report := <-c.queue:
					pending = &report
				default:
					continue
				}
			}
			if now.Sub(pending.End) >= 7*24*time.Hour {
				c.drop()
				pending = nil
				continue
			}
			retry, accepted := c.send(ctx, *pending)
			next = time.Now().Add(sendInterval)
			if retry {
				next = time.Now().Add(30 * time.Second)
				continue
			}
			if !accepted {
				c.drop()
			}
			pending = nil
		}
	}
}

func (c *Channel) send(ctx context.Context, r Report) (retry, accepted bool) {
	r.MachineID, r.Token, r.Dropped = c.machine, c.token, c.persisted
	body, err := json.Marshal(r)
	if err != nil || len(body) > maxBody {
		return false, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return true, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return true, false
	}
	var ack struct {
		Ack  bool
		Code string
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&ack) != nil {
		return false, false
	}
	return false, ack.Ack && ((resp.StatusCode == http.StatusAccepted && ack.Code == "QUEUED") ||
		(resp.StatusCode == http.StatusOK && ack.Code == "ALREADY_RECEIVED"))
}

func (c *Channel) persist() error {
	total := c.drops.Load()
	if total == c.persisted {
		return nil
	}
	dir := filepath.Dir(c.state)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".diag-m1-drops-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(strconv.FormatUint(total, 10))
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(file.Name(), c.state); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err = directory.Sync(); err != nil {
		return err
	}
	c.persisted = total
	return nil
}
