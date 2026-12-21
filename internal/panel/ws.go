package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/jitter"
	"github.com/ziruiya/xboard-node/internal/nlog"
	"github.com/gorilla/websocket"
)

// WSEvent types
const (
	WSEventSyncConfig    = "sync.config"
	WSEventSyncUsers     = "sync.users"
	WSEventSyncUserDelta = "sync.user.delta"
	WSEventSyncDevices   = "sync.devices"   // panel → node: global device state
	WSEventSyncNodes     = "sync.nodes"     // panel → machine: node list changed
	WSEventReportDevices = "report.devices" // node → panel: report device snapshot
)

// WSEvent is a parsed data event delivered to the service layer.
type WSEvent struct {
	StateRevision *uint64
	BaseRevision  *uint64
	Session       uint64
	Type          string
	Config        *NodeConfig
	Users         []User
	DeltaAction   string // "add" or "remove" (only for sync.user.delta)
	DeltaUsers    []User // users affected by the delta

	// Device sync fields
	DeviceUsers map[int][]string // userID -> IPs (for sync.devices)
	NodeID      int

	// Machine node discovery fields (for sync.nodes)
	Nodes []MachineNode
}

// WSStatusChange notifies the service when WS connectivity changes.
type WSStatusChange struct {
	Connected bool
}

// wsMessage is the JSON envelope for all WS messages.
type wsMessage struct {
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp int64           `json:"timestamp,omitempty"`
}

// Payload structures for data events.
type syncConfigPayload struct {
	Config    NodeConfig `json:"config"`
	Timestamp int64      `json:"timestamp"`
	NodeID    int        `json:"node_id"`
}

type syncUsersPayload struct {
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

type syncUserDeltaPayload struct {
	Action    string `json:"action"`
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

// syncDevicesPayload carries global device state from panel.
type syncDevicesPayload struct {
	Users     map[int][]string `json:"users"`
	Timestamp int64            `json:"timestamp"`
	NodeID    int              `json:"node_id"`
}

// syncNodesPayload carries the updated node list for a machine.
type syncNodesPayload struct {
	Nodes []MachineNode `json:"nodes"`
}

// WSClientConfig holds WebSocket client tuning options.
type WSClientConfig struct {
	StatusInterval   time.Duration
	HandshakeTimeout time.Duration
	BackoffInitial   time.Duration
	BackoffMax       time.Duration
	MachineID        int
}

// WSClient connects to the panel's Workerman WS server using native WebSocket.
// Authentication is done via query parameters (token + node_id) during the
// WebSocket handshake — no separate auth step needed.
var nextWSSession atomic.Uint64

type WSClient struct {
	sessionID uint64 // owned by the connection reader
	wsURL     string // base WS URL, e.g. ws://panel.example.com:8076
	token     string
	nodeID    int
	onEvent   func(WSEvent)
	onStatus  func(WSStatusChange)
	onPing    func() map[string]interface{}

	cfg WSClientConfig

	sessionMu       sync.Mutex
	session         chan wsMessage // non-nil only for a live session
	deviceSnapshots map[int]json.RawMessage
	deviceWake      chan struct{}
}

// NewWSClient creates a new WebSocket client.
// wsURL is the base WebSocket URL (e.g. "ws://panel.example.com:8076").
// token and nodeID are used for authentication via query parameters.
func NewWSClient(wsURL string, token string, nodeID int, cfg WSClientConfig, onEvent func(WSEvent), onStatus func(WSStatusChange), onPing func() map[string]interface{}) *WSClient {
	// Apply defaults
	if cfg.StatusInterval == 0 {
		cfg.StatusInterval = 10 * time.Second
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 15 * time.Second
	}
	if cfg.BackoffInitial == 0 {
		cfg.BackoffInitial = time.Second
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = 60 * time.Second
	}
	return &WSClient{
		wsURL:           wsURL,
		token:           token,
		nodeID:          nodeID,
		cfg:             cfg,
		onEvent:         onEvent,
		onStatus:        onStatus,
		onPing:          onPing,
		deviceSnapshots: make(map[int]json.RawMessage),
		deviceWake:      make(chan struct{}, 1),
	}
}

func (w *WSClient) IsConnected() bool {
	return w.Session() != 0
}

// Session identifies the live connection, or is zero while disconnected.
func (w *WSClient) Session() uint64 {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if w.session == nil {
		return 0
	}
	return w.sessionID
}

func (w *WSClient) enqueue(msg wsMessage) {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if w.session == nil {
		return
	}
	select {
	case w.session <- msg:
	default:
		nlog.Core().Warn("ws write channel full, skipping message")
	}
}

func (w *WSClient) notifyStatus(connected bool) {
	if w.onStatus != nil {
		w.onStatus(WSStatusChange{Connected: connected})
	}
}

// Run connects and reconnects until ctx is cancelled.
func (w *WSClient) Run(ctx context.Context) {
	backoff := w.cfg.BackoffInitial
	for {
		start := time.Now()
		err := w.connect(ctx)

		if err != nil && ctx.Err() == nil {
			nlog.Core().Warn("ws disconnected", "error", err)
		}

		select {
		case <-ctx.Done():
			return
		default:
		}

		// Reset backoff if the connection was up for a meaningful duration.
		if time.Since(start) > 2*time.Minute {
			backoff = w.cfg.BackoffInitial
		}

		// FP-N-18: full jitter (wait uniform in (0, cap]); once the
		// nominal cap is reached the cap is randomised (60s -> 45-75s).
		wait := jitter.BackoffDelay(backoff, w.cfg.BackoffMax)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = jitter.NextBackoff(backoff, w.cfg.BackoffInitial, w.cfg.BackoffMax)
	}
}

func (w *WSClient) connect(ctx context.Context) error {
	u, err := url.Parse(w.wsURL)
	if err != nil {
		w.notifyStatus(false)
		return fmt.Errorf("parse ws url: %w", withoutRequestURL(err))
	}
	q := u.Query()
	q.Set("token", w.token)
	if w.cfg.MachineID > 0 {
		q.Set("machine_id", strconv.Itoa(w.cfg.MachineID))
	} else {
		q.Set("node_id", strconv.Itoa(w.nodeID))
	}
	u.RawQuery = q.Encode()

	nlog.Core().Debug("ws connecting")

	dialer := websocket.Dialer{
		HandshakeTimeout: w.cfg.HandshakeTimeout,
	}
	conn, resp, err := dialer.DialContext(ctx, u.String(), httpua.Header())
	if err != nil {
		w.notifyStatus(false)
		if resp != nil {
			defer resp.Body.Close()
			return fmt.Errorf("dial websocket (HTTP %d): %w", resp.StatusCode, withoutRequestURL(err))
		}
		return fmt.Errorf("dial: %w", withoutRequestURL(err))
	}
	return w.serveConnection(ctx, conn, max(90*time.Second, 3*w.cfg.StatusInterval))
}

func (w *WSClient) serveConnection(ctx context.Context, conn *websocket.Conn, readTimeout time.Duration) error {
	defer w.notifyStatus(false)
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopCancel()
	if err := conn.SetReadDeadline(time.Now().Add(w.cfg.HandshakeTimeout)); err != nil {
		return fmt.Errorf("set auth read deadline: %w", err)
	}

	conn.SetReadLimit(10 << 20) // 10MB max message size

	// Read first message — expect auth.success or error
	var firstMsg wsMessage
	if err := conn.ReadJSON(&firstMsg); err != nil {
		return fmt.Errorf("read auth response: %w", safeWSReadError(err))
	}
	if err := w.validateAuthSuccess(firstMsg); err != nil {
		return err
	}
	// F-N-21-4 + H-18: validateAuthSuccess above now owns the
	// first-frame rule — only an auth.success whose data confirms
	// this node (or machine) identity establishes the session.
	refreshRead := func() error { return conn.SetReadDeadline(time.Now().Add(readTimeout)) }
	if err := refreshRead(); err != nil {
		return err
	}
	conn.SetPongHandler(func(string) error { return refreshRead() })

	reportTicker := jitter.NewTicker(w.cfg.StatusInterval)
	defer reportTicker.Stop()

	writeCh := make(chan wsMessage, 16)
	w.sessionMu.Lock()
	w.session = writeCh
	w.sessionID = nextWSSession.Add(1)
	clear(w.deviceSnapshots)
	w.sessionMu.Unlock()
	w.notifyStatus(true)
	w.handleMessage(firstMsg)

	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if err := refreshRead(); err != nil {
				errCh <- err
				return
			}
			w.handleMessage(msg)
			if msg.Event == "ping" {
				select {
				case writeCh <- wsMessage{Event: "pong"}:
				default:
					nlog.Core().Warn("ws write channel full, skipping pong")
				}
			}
		}
	}()

	defer func() {
		w.sessionMu.Lock()
		w.session = nil
		w.sessionMu.Unlock()
		conn.Close()
		<-done
	}()

	// This cursor belongs to this connection and advances only after WriteJSON.
	sentDevices := make(map[int]json.RawMessage)
	for {
		select {
		case <-ctx.Done():
			return nil

		case err := <-errCh:
			return fmt.Errorf("read: %w", safeWSReadError(err))

		case <-reportTicker.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)); err != nil {
				return fmt.Errorf("ping: %w", err)
			}
			// Send periodic node.status via WebSocket
			if w.onPing != nil {
				msg := wsMessage{Event: "node.status"}
				if stats := w.onPing(); stats != nil {
					data, _ := json.Marshal(stats)
					msg.Data = data
					msg.Timestamp = time.Now().Unix()
				}
				select {
				case writeCh <- msg:
				default:
					nlog.Core().Warn("ws write channel full, skipping status push (network slow?)")
				}
			}

		case <-w.deviceWake:
			if err := w.writeDeviceSnapshots(sentDevices, func(msg wsMessage) error {
				conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				return conn.WriteJSON(msg)
			}); err != nil {
				return fmt.Errorf("write device snapshot: %w", err)
			}

		case msg := <-writeCh:
			// Perform the actual network write asynchronously in this loop.
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteJSON(msg); err != nil {
				return fmt.Errorf("write: %w", err)
			}
		}
	}
}

func (w *WSClient) validateAuthSuccess(msg wsMessage) error {
	if msg.Event != "auth.success" {
		if msg.Event == "error" {
			return fmt.Errorf("panel rejected websocket authentication")
		}
		return fmt.Errorf("panel did not confirm websocket authentication (first event %q)", msg.Event)
	}

	var data map[string]json.RawMessage
	if err := json.Unmarshal(msg.Data, &data); err != nil || data == nil {
		return fmt.Errorf("invalid websocket auth.success data")
	}

	decodeNumber := func(raw json.RawMessage) (float64, error) {
		var value any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			return 0, err
		}
		number, ok := value.(json.Number)
		if !ok {
			return 0, fmt.Errorf("not a JSON number")
		}
		return number.Float64()
	}
	readNumber := func(field string) (float64, error) {
		raw, ok := data[field]
		if !ok {
			return 0, fmt.Errorf("missing %s", field)
		}
		return decodeNumber(raw)
	}

	if w.cfg.MachineID > 0 {
		machineID, err := readNumber("machine_id")
		if err != nil || machineID != float64(w.cfg.MachineID) {
			return fmt.Errorf("invalid websocket auth.success machine_id")
		}
		rawNodeIDs, ok := data["node_ids"]
		trimmedNodeIDs := bytes.TrimSpace(rawNodeIDs)
		if !ok || len(trimmedNodeIDs) == 0 || trimmedNodeIDs[0] != '[' {
			return fmt.Errorf("invalid websocket auth.success node_ids")
		}
		var nodeIDs []json.RawMessage
		if err := json.Unmarshal(rawNodeIDs, &nodeIDs); err != nil {
			return fmt.Errorf("invalid websocket auth.success node_ids")
		}
		for _, rawNodeID := range nodeIDs {
			if _, err := decodeNumber(rawNodeID); err != nil {
				return fmt.Errorf("invalid websocket auth.success node_ids")
			}
		}
		return nil
	}

	nodeID, err := readNumber("node_id")
	if err != nil || nodeID <= 0 || nodeID != float64(w.nodeID) {
		return fmt.Errorf("invalid websocket auth.success node_id")
	}
	return nil
}

func safeWSReadError(err error) error {
	if e, ok := err.(*websocket.CloseError); ok {
		return &websocket.CloseError{Code: e.Code}
	}
	return err
}

func (w *WSClient) handleMessage(msg wsMessage) {
	switch msg.Event {
	case "ping":
		// Server ping — handled by the pong timer reset above
		nlog.Core().Debug("ws received ping")

	case "auth.success":
		nlog.Core().Debug("ws auth confirmed")

	case WSEventSyncConfig:
		w.handleDataEvent(msg)

	case WSEventSyncUsers:
		w.handleDataEvent(msg)

	case WSEventSyncUserDelta:
		w.handleDataEvent(msg)

	case WSEventSyncDevices:
		w.handleDataEvent(msg)

	case WSEventSyncNodes:
		w.handleDataEvent(msg)

	default:
		nlog.Core().Debug("ws unknown event")
	}
}

func (w *WSClient) handleDataEvent(msg wsMessage) {
	var event WSEvent
	event.Type = msg.Event
	event.Session = w.sessionID
	if msg.Event == WSEventSyncConfig || msg.Event == WSEventSyncUsers || msg.Event == WSEventSyncUserDelta {
		var revision struct {
			StateRevision *uint64 `json:"state_revision"`
			BaseRevision  *uint64 `json:"base_revision"`
		}
		if err := json.Unmarshal(msg.Data, &revision); err != nil {
			nlog.Core().Warn("ws: cannot decode state revision", "error", err)
			return
		}
		event.StateRevision = revision.StateRevision
		event.BaseRevision = revision.BaseRevision
	}

	// Helper to unmarshal and decode with weak Typing
	decodeData := func(data []byte, target interface{}) error {
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		if err := decodeWeakRaw(raw, target); err != nil {
			return fmt.Errorf("invalid payload field types (%T)", err)
		}
		return nil
	}

	switch msg.Event {
	case WSEventSyncConfig:
		nlog.Core().Debug("ws sync config event received")
		var p syncConfigPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode config payload", "error", err)
			return
		}
		if p.Config.Protocol == "" {
			nlog.Core().Warn("ws: config payload missing protocol")
			return
		}
		event.Config = &p.Config
		if p.NodeID > 0 {
			event.NodeID = p.NodeID
		} else if p.Config.NodeID > 0 {
			event.NodeID = p.Config.NodeID
		}

	case WSEventSyncUsers:
		nlog.Core().Debug("ws sync users event received")
		// NODE-010: an explicit "users": [] is a valid full snapshot —
		// it means nobody is authorized any more and the local set
		// must be cleared. Only a MISSING (or null) users field is a
		// malformed payload. The old len==0 check dropped the empty
		// snapshot, so while WS stayed connected (suppressing REST
		// reconciliation) previously loaded credentials kept working
		// indefinitely.
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(msg.Data, &probe); err != nil {
			nlog.Core().Warn("ws: cannot decode users payload", "error", err)
			return
		}
		rawUsers, present := probe["users"]
		if !present || string(rawUsers) == "null" {
			nlog.Core().Warn("ws: users payload missing users field")
			return
		}
		var p syncUsersPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode users payload", "error", err)
			return
		}
		if p.Users == nil {
			p.Users = []User{}
		}
		event.Users = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncUserDelta:
		nlog.Core().Debug("ws sync user delta event received")
		var p syncUserDeltaPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode user delta payload", "error", err)
			return
		}
		if p.Action == "" {
			nlog.Core().Warn("ws: user delta payload missing action")
			return
		}
		if len(p.Users) == 0 {
			nlog.Core().Warn("ws: user delta payload has no users")
			return
		}
		event.DeltaAction = p.Action
		event.DeltaUsers = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncDevices:
		nlog.Core().Debug("ws sync devices event received")
		var p syncDevicesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode devices payload", "error", err)
			return
		}
		event.DeviceUsers = p.Users
		event.NodeID = p.NodeID

	case WSEventSyncNodes:
		nlog.Core().Info("ws sync nodes event received (machine node list changed)")
		var p syncNodesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode nodes payload", "error", err)
			return
		}
		event.Nodes = p.Nodes
	}

	w.onEvent(event)
}

// SendDeviceReport sends local device snapshot to panel via WS.
func (w *WSClient) SendDeviceReport(devices map[int][]string) {
	w.SendDeviceReportForNode(0, devices)
}

// SendDeviceReportForNode sends a device report tagged with a specific node_id.
// nodeID == 0 omits the field (legacy single-node mode).
func (w *WSClient) SendDeviceReportForNode(nodeID int, devices map[int][]string) {
	w.SendDeviceReportForSession(nodeID, devices, 0)
}

// SendDeviceReportForSession queues a snapshot only for the connection sampled by the caller.
func (w *WSClient) SendDeviceReportForSession(nodeID int, devices map[int][]string, session uint64) {
	if devices == nil {
		devices = map[int][]string{}
	}
	payload := map[string]interface{}{"alive_complete": true}
	if nodeID > 0 {
		payload["node_id"] = nodeID
		payload["devices"] = devices
	} else {
		for uid, ips := range devices {
			payload[strconv.Itoa(uid)] = ips
		}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if session != 0 && (w.session == nil || w.sessionID != session) {
		return
	}
	if !bytes.Equal(w.deviceSnapshots[nodeID], data) {
		w.deviceSnapshots[nodeID] = data
		w.wakeDevicesLocked()
	}
}

func (w *WSClient) ForgetDeviceReportForNode(nodeID int) {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	delete(w.deviceSnapshots, nodeID)
	w.wakeDevicesLocked()
}

func (w *WSClient) wakeDevicesLocked() {
	select {
	case w.deviceWake <- struct{}{}:
	default:
	}
}

func (w *WSClient) writeDeviceSnapshots(sent map[int]json.RawMessage, write func(wsMessage) error) error {
	w.sessionMu.Lock()
	for nodeID := range sent {
		if _, exists := w.deviceSnapshots[nodeID]; !exists {
			delete(sent, nodeID)
		}
	}
	pending := make(map[int]json.RawMessage)
	for nodeID, data := range w.deviceSnapshots {
		if !bytes.Equal(sent[nodeID], data) {
			pending[nodeID] = data
		}
	}
	w.sessionMu.Unlock()
	for nodeID, data := range pending {
		if err := write(wsMessage{Event: WSEventReportDevices, Data: data, Timestamp: time.Now().Unix()}); err != nil {
			return err
		}
		sent[nodeID] = data
	}
	return nil
}

// SendNodeStatus sends a node.status event with the given node_id (machine mode).
func (w *WSClient) SendNodeStatus(nodeID int, stats map[string]interface{}) {
	if !w.IsConnected() || stats == nil {
		return
	}
	if nodeID > 0 {
		stats["node_id"] = nodeID
	}
	data, _ := json.Marshal(stats)
	msg := wsMessage{
		Event:     "node.status",
		Data:      data,
		Timestamp: time.Now().Unix(),
	}
	w.enqueue(msg)
}

// SendRaw sends a raw message to the panel via WebSocket.
func (w *WSClient) SendRaw(event string, data json.RawMessage) {
	if !w.IsConnected() {
		return
	}

	msg := wsMessage{
		Event:     event,
		Data:      data,
		Timestamp: time.Now().Unix(),
	}

	w.enqueue(msg)
}
