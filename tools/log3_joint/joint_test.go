package log3joint

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	log3pkg "github.com/cedar2025/xboard-node/internal/log3"
)

func TestJointRingAndFreezeFlow(t *testing.T) {
	dir := t.TempDir()
	ring, err := log3pkg.NewRing(dir, 4242, "fictional-machine-token")
	if err != nil {
		t.Fatal(err)
	}
	agg := log3pkg.NewAggregator(ring, 7, 1)
	h := log3pkg.HourStart(time.Now())

	// Exercisers for a domain request, an IP request with TLS SNI, and DNS.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			_, _ = c.Write([]byte("ok"))
		}
	}()
	c, _ := net.Dial("tcp", ln.Addr().String())
	if c != nil {
		_, _ = c.Write([]byte("domain-target"))
		c.Close()
	}

	agg.Record(log3pkg.Observation{Window: h, NodeID: 7, UserID: 101, DestDomain: "domain.example", DestPort: 443, FactSource: "requested_domain", Sessions: 1, BytesUp: 120, BytesDown: 300})
	agg.Record(log3pkg.Observation{Window: h, NodeID: 7, UserID: 101, DestIP: "127.0.0.1", DestDomain: "sni.example", DestPort: 443, FactSource: "sni_observed", Sessions: 1, BytesUp: 80, BytesDown: 160})
	agg.Record(log3pkg.Observation{Window: h, NodeID: 7, UserID: 101, DestDomain: "dns.example", DestPort: 53, FactSource: "dns_query", Sessions: 1, BytesUp: 50, BytesDown: 90})
	if err := agg.Flush(); err != nil {
		t.Fatal(err)
	}

	var uploads int
	var acked int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/destlog/commands":
			if uploads == 0 {
				_ = json.NewEncoder(w).Encode(log3pkg.FreezePoll{})
				return
			}
			_ = json.NewEncoder(w).Encode(log3pkg.FreezePoll{Commands: []log3pkg.FreezeCommand{{CommandID: "joint-cmd", UserIDs: []int{101}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case "/api/v2/diagnostics/destlog/slices":
			uploads++
			var payload struct {
				SHA256 string        `json:"sha256"`
				Rows   []log3pkg.Row `json:"rows"`
			}
			if err := json.NewDecoder(rq.Body).Decode(&payload); err != nil {
				t.Errorf("decode: %v", err)
			}
			ok := payload.SHA256 == log3pkg.CanonicalHash(payload.Rows)
			_ = json.NewEncoder(w).Encode(log3pkg.SliceReply{SliceID: "joint-slice", ReceivedRows: len(payload.Rows), HashOK: ok})
		default:
			if bytes.Contains([]byte(rq.URL.Path), []byte("/ack")) {
				acked++
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()

	client := log3pkg.NewFreezeClient(server.URL, "fictional-machine-token", 4242, 7, 1, ring)
	client.SetHTTPClient(server.Client())

	// Negative: a poll with no command sends no slice data.
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if uploads != 0 {
		t.Fatalf("destination traffic uploaded before freeze command: %d slices", uploads)
	}

	// Make the next poll return a command.
	uploads = -1
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if uploads != 0 {
		t.Fatalf("unexpected upload count: %d", uploads)
	}

	ringRows, err := ring.ReadSlice([]int{101}, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(ringRows) == 0 {
		t.Fatal("no ring rows")
	}
	if len(ringRows) != 3 {
		t.Fatalf("ring rows=%d want 3", len(ringRows))
	}
	if acked != 1 {
		t.Fatalf("ack count=%d want 1", acked)
	}
	_ = os.RemoveAll(dir)
}
