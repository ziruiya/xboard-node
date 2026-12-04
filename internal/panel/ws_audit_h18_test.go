package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWSFirstFrameRequiresValidAuthentication(t *testing.T) {
	tests := []struct {
		name string
		msg  wsMessage
	}{
		{name: "error", msg: wsMessage{Event: "error"}},
		{name: "ping", msg: wsMessage{Event: "ping"}},
		{name: "unknown event", msg: wsMessage{Event: "bogus.event"}},
		{name: "data event", msg: wsMessage{Event: WSEventSyncUsers}},
		{name: "auth without data", msg: wsMessage{Event: "auth.success"}},
		{
			name: "mismatched node",
			msg:  wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":2}`)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := scriptedWSFirstFrameServer(t, tt.msg, nil)
			defer server.Close()

			events := make(chan WSEvent, 1)
			statuses := make(chan WSStatusChange, 4)
			client := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "token", 1,
				WSClientConfig{HandshakeTimeout: time.Second},
				func(event WSEvent) { events <- event },
				func(status WSStatusChange) { statuses <- status },
				nil)

			err := client.connect(context.Background())
			if err == nil {
				t.Fatal("connect succeeded with an invalid first frame")
			}
			if client.IsConnected() || client.Session() != 0 {
				t.Fatalf("invalid first frame published session %d", client.Session())
			}
			for {
				select {
				case status := <-statuses:
					if status.Connected {
						t.Fatal("invalid first frame published connected status")
					}
				default:
					select {
					case event := <-events:
						t.Fatalf("invalid first frame delivered event %+v", event)
					default:
						return
					}
				}
			}
		})
	}
}

func TestWSValidFirstFrameAuthenticatesAndDeliversNextEvent(t *testing.T) {
	following := wsMessage{
		Event: WSEventSyncUsers,
		Data:  json.RawMessage(`{"users":[],"node_id":1}`),
	}
	server := scriptedWSFirstFrameServer(t,
		wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":1}`)},
		&following)
	defer server.Close()

	events := make(chan WSEvent, 1)
	statuses := make(chan WSStatusChange, 4)
	client := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "token", 1,
		WSClientConfig{HandshakeTimeout: time.Second},
		func(event WSEvent) { events <- event },
		func(status WSStatusChange) { statuses <- status },
		nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.connect(ctx) }()

	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	connected := false
	for !connected {
		select {
		case status := <-statuses:
			connected = status.Connected
		case <-deadline.C:
			t.Fatal("valid authentication did not publish connected status")
		}
	}
	if client.Session() == 0 {
		t.Fatal("valid authentication did not publish a session")
	}
	select {
	case event := <-events:
		if event.Type != WSEventSyncUsers {
			t.Fatalf("event type = %q, want %q", event.Type, WSEventSyncUsers)
		}
	case <-time.After(time.Second):
		t.Fatal("following sync.users frame was not delivered")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("connection did not close after cancellation")
	}
	if client.IsConnected() || client.Session() != 0 {
		t.Fatalf("session %d remained live after cancellation", client.Session())
	}
}

func TestWSAuthSuccessValidatesMachineIdentity(t *testing.T) {
	tests := []struct {
		name string
		data string
		ok   bool
	}{
		{name: "empty node list", data: `{"machine_id":3,"node_ids":[]}`, ok: true},
		{name: "numeric node list", data: `{"machine_id":3,"node_ids":[1,5]}`, ok: true},
		{name: "missing machine", data: `{"node_ids":[]}`},
		{name: "string machine", data: `{"machine_id":"3","node_ids":[]}`},
		{name: "wrong machine", data: `{"machine_id":4,"node_ids":[]}`},
		{name: "missing node list", data: `{"machine_id":3}`},
		{name: "null node list", data: `{"machine_id":3,"node_ids":null}`},
		{name: "non-numeric node", data: `{"machine_id":3,"node_ids":[1,"5"]}`},
	}
	client := NewWSClient("", "", 0, WSClientConfig{MachineID: 3}, nil, nil, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := client.validateAuthSuccess(wsMessage{
				Event: "auth.success",
				Data:  json.RawMessage(tt.data),
			})
			if (err == nil) != tt.ok {
				t.Fatalf("validation error = %v, want success %t", err, tt.ok)
			}
		})
	}
}

func scriptedWSFirstFrameServer(t *testing.T, first wsMessage, following *wsMessage) *httptest.Server {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if conn.WriteJSON(first) != nil {
			return
		}
		if following != nil && conn.WriteJSON(*following) != nil {
			return
		}
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
}
