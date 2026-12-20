package log3

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/jitter"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

type FreezeCommand struct {
	CommandID      int    `json:"command_id"`
	NodeID         int    `json:"node_id"`
	EventRef       string `json:"event_ref"`
	EntryMappingID int    `json:"entry_mapping_id"`
	UserIDs        []int  `json:"user_ids"`
	WindowStartUTC string `json:"window_start_utc"`
	WindowEndUTC   string `json:"window_end_utc"`
	Reason         string `json:"reason"`
	IssuedBy       string `json:"issued_by"`
	IssuedAt       string `json:"issued_at"`
}

type FreezePoll struct {
	Commands []FreezeCommand `json:"commands"`
}

type SliceReply struct {
	SliceID       int  `json:"slice_id"`
	ReceivedRows  int  `json:"received_rows"`
	HashOK        bool `json:"hash_ok"`
	ExistingSlice bool `json:"existing_slice"`
}

type freezeSlicePayload struct {
	CommandID       int    `json:"command_id"`
	MachineID       int    `json:"machine_id"`
	NodeID          int    `json:"node_id"`
	AgentGeneration int    `json:"agent_generation"`
	EntryMappingID  int    `json:"entry_mapping_id"`
	WindowStartUTC  string `json:"window_start_utc"`
	WindowEndUTC    string `json:"window_end_utc"`
	RowCount        int    `json:"row_count"`
	SHA256          string `json:"sha256"`
	Rows            []Row  `json:"rows"`
}

type FreezeClient struct {
	baseURL         string
	token           string
	machineID       int
	nodeID          int
	agentGeneration int
	ring            *Ring
	httpClient      *http.Client
	mu              sync.Mutex
	pollEvery       time.Duration
	closed          chan struct{}
	closeOnce       sync.Once
	stopped         bool
	inFlight        sync.WaitGroup
	polling         atomic.Bool
}

func NewFreezeClient(baseURL, token string, machineID, nodeID, agentGeneration int, ring *Ring) *FreezeClient {
	return &FreezeClient{
		baseURL: stringsTrim(baseURL), token: token, machineID: machineID, nodeID: nodeID,
		agentGeneration: agentGeneration, ring: ring,
		httpClient: &http.Client{Timeout: 10 * time.Second},
		pollEvery:  30 * time.Second, closed: make(chan struct{}),
	}
}

func stringsTrim(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func (c *FreezeClient) SetPollInterval(d time.Duration) { c.mu.Lock(); c.pollEvery = d; c.mu.Unlock() }
func (c *FreezeClient) SetHTTPClient(h *http.Client)    { c.mu.Lock(); c.httpClient = h; c.mu.Unlock() }
func (c *FreezeClient) Stop() {
	c.mu.Lock()
	c.stopped = true
	c.closeOnce.Do(func() { close(c.closed) })
	c.mu.Unlock()
	c.inFlight.Wait()
}

func (c *FreezeClient) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return false
	}
	select {
	case <-c.closed:
		c.stopped = true
		return false
	default:
	}
	c.inFlight.Add(1)
	return true
}

func (c *FreezeClient) Start(ctx context.Context) {
	if c.ring != nil {
		if err := c.ring.Evict(time.Now().UTC()); err != nil {
			nlog.Core().Warn("destlog ring eviction failed", "err", err)
		}
	}
	go func() {
		t := jitter.NewTicker(c.PollInterval())
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.closed:
				return
			case <-t.C:
				c.PollOnce(ctx)
				c.ReleaseExpired()
				if c.ring != nil {
					if err := c.ring.Evict(time.Now().UTC()); err != nil {
						nlog.Core().Warn("destlog ring eviction failed", "err", err)
					}
				}
			}
		}
	}()
}

func (c *FreezeClient) PollInterval() time.Duration {
	c.mu.Lock()
	d := c.pollEvery
	c.mu.Unlock()
	if d <= 0 {
		return 30 * time.Second
	}
	return d
}

func (c *FreezeClient) ReleaseExpired() {
	if c.ring != nil {
		if err := c.ring.ReleaseExpired(time.Now().UTC()); err != nil {
			nlog.Core().Warn("destlog pin expiry persistence failed", "err", err)
		}
	}
}

func (c *FreezeClient) authURL(path string) string {
	u, err := url.Parse(c.baseURL + path)
	if err != nil {
		return c.baseURL + path
	}
	q := u.Query()
	q.Set("machine_id", strconv.Itoa(c.machineID))
	q.Set("token", c.token)
	q.Set("node_id", strconv.Itoa(c.nodeID))
	u.RawQuery = q.Encode()
	return u.String()
}

func (c *FreezeClient) do(ctx context.Context, method, path string, payload interface{}, out interface{}) (int, error) {
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return 0, err
		}
	}
	return c.doRaw(ctx, method, path, body, payload != nil, out)
}

func (c *FreezeClient) doRaw(ctx context.Context, method, path string, body []byte, hasBody bool, out interface{}) (int, error) {
	var requestBody io.Reader
	if hasBody {
		requestBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.authURL(path), requestBody)
	if err != nil {
		return 0, err
	}
	httpua.Apply(req)
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
	c.mu.Lock()
	hc := c.httpClient
	c.mu.Unlock()
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("http status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func (c *FreezeClient) PollOnce(ctx context.Context) error {
	if !c.begin() {
		return nil
	}
	defer c.inFlight.Done()
	if !c.polling.CompareAndSwap(false, true) {
		return nil
	}
	defer c.polling.Store(false)
	var pol FreezePoll
	status, err := c.do(ctx, http.MethodGet, "/api/v2/diagnostics/dest/commands", nil, &pol)
	if err != nil {
		return fmt.Errorf("poll status %d: %w", status, err)
	}
	var processErr error
	for _, cmd := range pol.Commands {
		select {
		case <-c.closed:
			return processErr
		default:
		}
		if err := c.process(ctx, cmd); err != nil && processErr == nil {
			processErr = err
		}
	}
	return processErr
}

func (c *FreezeClient) process(ctx context.Context, cmd FreezeCommand) error {
	if !c.begin() {
		return nil
	}
	defer c.inFlight.Done()
	if cmd.NodeID != 0 && cmd.NodeID != c.nodeID {
		return nil
	}
	start, err := time.Parse(time.RFC3339, cmd.WindowStartUTC)
	if err != nil {
		return c.failAck(ctx, cmd, "invalid window_start_utc")
	}
	end, err := time.Parse(time.RFC3339, cmd.WindowEndUTC)
	if err != nil {
		return c.failAck(ctx, cmd, "invalid window_end_utc")
	}
	if c.ring == nil {
		return c.failAck(ctx, cmd, "ring unavailable")
	}
	commandKey := strconv.Itoa(cmd.CommandID)
	if err := c.ring.PinSlice(commandKey, cmd.UserIDs, start, end); err != nil {
		return errors.Join(fmt.Errorf("pin freeze slice: %w", err), c.failAck(ctx, cmd, err.Error()))
	}
	finish := func(payload interface{}) error {
		if err := c.ackTerminal(ctx, cmd, payload); err != nil {
			return err
		}
		if err := c.ring.Unpin(commandKey); err != nil {
			nlog.Core().Warn("destlog pin release failed after ack", "command_id", cmd.CommandID, "err", err)
			return err
		}
		return nil
	}

	payloadBytes, hasPayload := c.ring.PinPayload(commandKey, start, end)
	if !hasPayload {
		rows, err := c.ring.ReadSlice(cmd.UserIDs, start, end)
		if err != nil {
			return finish(map[string]interface{}{"status": "failed", "detail": err.Error()})
		}
		if rows == nil {
			rows = make([]Row, 0)
		}
		payload := freezeSlicePayload{
			CommandID: cmd.CommandID, MachineID: c.machineID, NodeID: c.nodeID, AgentGeneration: c.agentGeneration,
			EntryMappingID: cmd.EntryMappingID, WindowStartUTC: cmd.WindowStartUTC, WindowEndUTC: cmd.WindowEndUTC,
			RowCount: len(rows), Rows: rows, SHA256: CanonicalHash(rows),
		}
		payloadBytes, err = json.Marshal(payload)
		if err != nil {
			return finish(map[string]interface{}{"status": "failed", "detail": err.Error()})
		}
		payloadBytes, err = c.ring.StorePinPayload(commandKey, start, end, payloadBytes)
		if err != nil {
			return errors.Join(fmt.Errorf("persist freeze payload: %w", err), finish(map[string]interface{}{"status": "failed", "detail": err.Error()}))
		}
	}
	var reply SliceReply
	var finalErr error
	for attempt := 0; attempt < 3; attempt++ {
		reply = SliceReply{}
		status, err := c.doRaw(ctx, http.MethodPost, "/api/v2/diagnostics/dest/slices", payloadBytes, true, &reply)
		if err == nil && status >= 200 && status < 300 && reply.ExistingSlice && reply.SliceID != 0 && reply.HashOK {
			return finish(map[string]interface{}{"status": "uploaded", "slice_id": reply.SliceID})
		}
		if err == nil && status >= 200 && status < 300 && !reply.ExistingSlice && reply.HashOK {
			return finish(map[string]interface{}{"status": "uploaded", "slice_id": reply.SliceID})
		}
		if err != nil {
			finalErr = err
		} else if !reply.HashOK {
			finalErr = fmt.Errorf("panel hash mismatch")
		}
		if attempt < 2 {
			timer := time.NewTimer(time.Duration(1<<attempt) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return finish(map[string]interface{}{"status": "failed", "detail": "context cancelled"})
			case <-timer.C:
			}
		}
	}
	detail := "upload failed"
	if finalErr != nil {
		detail = finalErr.Error()
	}
	return finish(map[string]interface{}{"status": "failed", "detail": detail})
}

func (c *FreezeClient) ack(ctx context.Context, cmd FreezeCommand, payload interface{}) error {
	path := fmt.Sprintf("/api/v2/diagnostics/dest/commands/%d/ack", cmd.CommandID)
	status, err := c.do(ctx, http.MethodPost, path, payload, nil)
	if err != nil {
		nlog.Core().Warn("destlog ack failed", "command_id", cmd.CommandID, "status", status, "err", err)
		return err
	}
	return nil
}

func (c *FreezeClient) ackTerminal(ctx context.Context, cmd FreezeCommand, payload interface{}) error {
	if ctx.Err() == nil {
		return c.ack(ctx, cmd, payload)
	}
	ackCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return c.ack(ackCtx, cmd, payload)
}

func (c *FreezeClient) failAck(ctx context.Context, cmd FreezeCommand, detail string) error {
	return c.ackTerminal(ctx, cmd, map[string]interface{}{"status": "failed", "detail": detail})
}
