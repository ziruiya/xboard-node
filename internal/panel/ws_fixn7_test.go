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

// F-N-21-4 regression: a first frame that is not auth.success must not
// establish a session.
func TestServeConnectionRejectsUnauthenticatedFirstFrame(t *testing.T) {
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteJSON(wsMessage{Event: "sync.config"})
		time.Sleep(200 * time.Millisecond)
	}))
	defer srv.Close()

	c := &WSClient{
		cfg:             WSClientConfig{HandshakeTimeout: 2 * time.Second, StatusInterval: time.Second},
		deviceSnapshots: map[int]json.RawMessage{},
	}
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = c.serveConnection(context.Background(), conn, time.Second)
	if err == nil || !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("serveConnection error = %v, want authentication rejection", err)
	}
	if c.session != nil {
		t.Fatal("session must not be established for an unauthenticated peer")
	}
}
