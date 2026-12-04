package relay

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/panel"
	coreservice "github.com/go-gost/core/service"
)

type h17Service struct {
	coreservice.Service
}

func (h17Service) Close() error { return nil }

func newH17Fixture(t *testing.T) (*Manager, *batch5Panel, panel.RelayRule, panel.RelayRule) {
	t.Helper()
	rule := func(code string, port int) panel.RelayRule {
		return panel.RelayRule{
			RuleCode: code, Transport: "tcp", ListenIP: "127.0.0.1", ListenPort: port,
			TargetType: "MANUAL", TargetHost: "192.0.2.1", TargetPort: 9000,
		}
	}
	held, normal := rule("RL000123", 9001), rule("RL000124", 9002)
	client := &batch5Panel{doc: h17Document(1, held, normal)}
	m := batch5Manager(t.TempDir(), client)
	m.interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	for _, spec := range client.doc.Rules {
		m.running[spec.RuleCode] = &ruleRuntime{
			spec: normalizeRule(spec), targetIP: spec.TargetHost,
			services: []*svcRef{{svc: h17Service{}}},
		}
	}
	m.syncOnce(context.Background())
	requireH17Ack(t, client, 1, batch5Ack{version: 1, applied: true})
	return m, client, held, normal
}

func h17Document(version int, rules ...panel.RelayRule) *panel.RelayDocument {
	return &panel.RelayDocument{
		Protocol: "relay.config.v1", MachineID: 99, RelayEnabled: true,
		MachineStatus: "ENABLED", Version: version, Rules: rules,
	}
}

func holdH17Runtime(t *testing.T, m *Manager, rule panel.RelayRule) *ruleRuntime {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	rt := m.running[rule.RuleCode]
	if rt == nil || !rt.healthy() {
		t.Fatalf("expected a healthy runtime for %s", rule.RuleCode)
	}
	// Inject an unhealthy service and five recent restarts without
	// invoking the independent crash-time suspect ACK path.
	rt.services[0].done.Store(true)
	now := time.Now()
	rt.restarts = []time.Time{now, now, now, now, now}
	return rt
}

func requireH17Ack(t *testing.T, client *batch5Panel, count int, want batch5Ack) {
	t.Helper()
	if len(client.acks) != count || client.acks[count-1] != want {
		t.Fatalf("ACKs = %+v, want %d ACKs ending with %+v", client.acks, count, want)
	}
}

func requireH17Applied(t *testing.T, m *Manager, version int) {
	t.Helper()
	if hash := fmt.Sprintf("hash-%d", version); m.appliedVersion != version || m.appliedHash != hash {
		t.Fatalf("applied state = (%d, %q), want (%d, %q)", m.appliedVersion, m.appliedHash, version, hash)
	}
}

func TestH17a_HeldRuleFailsCompletionACK(t *testing.T) {
	m, client, held, normal := newH17Fixture(t)
	heldRuntime := holdH17Runtime(t, m, held)
	normalRuntime := m.running[normal.RuleCode]
	client.doc = h17Document(2, held, normal)
	m.syncOnce(context.Background())

	requireH17Ack(t, client, 2, batch5Ack{version: 2, err: "held:" + held.RuleCode})
	requireH17Applied(t, m, 1)
	if heldRuntime.version != 1 {
		t.Fatalf("held runtime advanced to version %d", heldRuntime.version)
	}
	if m.running[normal.RuleCode] != normalRuntime || !normalRuntime.healthy() {
		t.Fatal("healthy runtime was disturbed")
	}
}

func TestH17b_RepeatedPollsDeduplicateHeldACK(t *testing.T) {
	m, client, held, normal := newH17Fixture(t)
	rt := holdH17Runtime(t, m, held)
	client.doc = h17Document(2, held, normal)

	for range 3 {
		m.syncOnce(context.Background())
		requireH17Ack(t, client, 2, batch5Ack{version: 2, err: "held:" + held.RuleCode})
		if m.running[held.RuleCode] != rt || rt.closed.Load() || rt.healthy() {
			t.Fatal("poll bypassed crash backoff")
		}
	}

	holdH17Runtime(t, m, normal)
	bothHeld := "held:" + held.RuleCode + "," + normal.RuleCode
	m.syncOnce(context.Background())
	requireH17Ack(t, client, 3, batch5Ack{version: 2, err: bothHeld})

	client.doc = h17Document(3, held, normal)
	m.syncOnce(context.Background())
	requireH17Ack(t, client, 4, batch5Ack{version: 3, err: bothHeld})
}

func TestH17c_RecoveryCatchesUpSameVersion(t *testing.T) {
	m, client, held, normal := newH17Fixture(t)
	rt := holdH17Runtime(t, m, held)
	client.doc = h17Document(2, held, normal)
	m.syncOnce(context.Background())
	requireH17Ack(t, client, 2, batch5Ack{version: 2, err: "held:" + held.RuleCode})

	rt.services[0].done.Store(false)
	m.syncOnce(context.Background())

	requireH17Ack(t, client, 3, batch5Ack{version: 2, applied: true})
	if len(client.ackHashes) != 3 || client.ackHashes[2] != "hash-2" {
		t.Fatalf("recovery ACK hash = %v, want hash-2", client.ackHashes)
	}
	requireH17Applied(t, m, 2)
	if m.running[held.RuleCode] != rt || !rt.healthy() || rt.version != 2 {
		t.Fatal("expected the recovered runtime to be kept at version 2")
	}
}

func TestH17d_AllHealthyACKAdvancesVersion(t *testing.T) {
	m, client, first, second := newH17Fixture(t)
	client.doc = h17Document(2, first, second)
	m.syncOnce(context.Background())

	requireH17Ack(t, client, 2, batch5Ack{version: 2, applied: true})
	requireH17Applied(t, m, 2)
}

func TestH17e_RemovingHeldRuleAllowsSuccessACK(t *testing.T) {
	for _, version := range []int{2, 3} {
		t.Run(fmt.Sprintf("version_%d", version), func(t *testing.T) {
			m, client, held, normal := newH17Fixture(t)
			holdH17Runtime(t, m, held)
			normalRuntime := m.running[normal.RuleCode]
			client.doc = h17Document(2, held, normal)
			m.syncOnce(context.Background())
			requireH17Ack(t, client, 2, batch5Ack{version: 2, err: "held:" + held.RuleCode})

			client.doc = h17Document(version, normal)
			m.syncOnce(context.Background())

			requireH17Ack(t, client, 3, batch5Ack{version: version, applied: true})
			requireH17Applied(t, m, version)
			if m.running[held.RuleCode] != nil || m.running[normal.RuleCode] != normalRuntime || !normalRuntime.healthy() {
				t.Fatal("expected only the original healthy runtime to remain")
			}
		})
	}
}

func TestH17HeldACKRetriesAfterTransportFailure(t *testing.T) {
	m, client, held, normal := newH17Fixture(t)
	holdH17Runtime(t, m, held)
	client.doc = h17Document(2, held, normal)
	client.ackFailures = 1

	m.syncOnce(context.Background())
	failed := batch5Ack{version: 2, err: "held:" + held.RuleCode}
	if len(client.ackAttempts) != 2 || client.ackAttempts[1] != failed ||
		len(client.acks) != 1 || m.lastHeldAckVersion != 0 {
		t.Fatalf("failed held ACK attempt was not left retryable: attempts=%v delivered=%v dedup=(%d,%q)",
			client.ackAttempts, client.acks, m.lastHeldAckVersion, m.lastHeldAckKey)
	}

	m.syncOnce(context.Background())
	if len(client.ackAttempts) != 3 || client.ackAttempts[2] != failed ||
		len(client.acks) != 2 || client.acks[1] != failed {
		t.Fatalf("held ACK was not delivered on retry: attempts=%v delivered=%v", client.ackAttempts, client.acks)
	}

	m.syncOnce(context.Background())
	if len(client.ackAttempts) != 3 || len(client.acks) != 2 ||
		m.lastHeldAckVersion != 2 || m.lastHeldAckKey != held.RuleCode {
		t.Fatalf("successful held ACK was not deduplicated: attempts=%v delivered=%v dedup=(%d,%q)",
			client.ackAttempts, client.acks, m.lastHeldAckVersion, m.lastHeldAckKey)
	}
}

func TestH17HeldACKSuccessfulDeliveryIsDeduplicated(t *testing.T) {
	m, client, held, normal := newH17Fixture(t)
	holdH17Runtime(t, m, held)
	client.doc = h17Document(2, held, normal)

	for range 4 {
		m.syncOnce(context.Background())
	}
	want := batch5Ack{version: 2, err: "held:" + held.RuleCode}
	if len(client.acks) != 2 || client.acks[1] != want ||
		len(client.ackAttempts) != 2 || client.ackAttempts[1] != want {
		t.Fatalf("successful held ACK was duplicated: attempts=%v delivered=%v", client.ackAttempts, client.acks)
	}
}

func TestH17RealSwapRecoversHeldRuleAfterBackoff(t *testing.T) {
	m, client, held, normal := newH17Fixture(t)
	held.ListenPort = freePort(t)
	heldRuntime := m.running[held.RuleCode]
	heldRuntime.spec = normalizeRule(held)
	heldRuntime.targetIP = held.TargetHost
	normalRuntime := m.running[normal.RuleCode]
	now := time.Now()
	m.now = func() time.Time { return now }
	heldRuntime.restarts = []time.Time{now, now, now, now, now}
	heldRuntime.services[0].done.Store(true)
	client.doc = h17Document(2, held, normal)
	t.Cleanup(func() {
		m.mu.Lock()
		for _, rt := range m.running {
			m.closeRuntimeLocked(rt)
		}
		m.running = make(map[string]*ruleRuntime)
		stopped := m.zombieRuntimesLocked()
		m.mu.Unlock()
		m.waitDrain(context.Background(), stopped)
	})

	m.syncOnce(context.Background())
	requireH17Ack(t, client, 2, batch5Ack{version: 2, err: "held:" + held.RuleCode})
	if m.running[held.RuleCode] != heldRuntime || heldRuntime.closed.Load() {
		t.Fatal("rule did not remain held during crash backoff")
	}

	now = now.Add(11 * time.Minute)
	m.syncOnce(context.Background())

	requireH17Ack(t, client, 3, batch5Ack{version: 2, applied: true})
	requireH17Applied(t, m, 2)
	recovered := m.running[held.RuleCode]
	if recovered == nil {
		t.Fatal("swap did not register a recovered runtime")
	}
	if recovered == heldRuntime || !heldRuntime.closed.Load() || !recovered.healthy() ||
		recovered.version != 2 || m.lastHeldAckVersion != 0 || m.lastHeldAckKey != "" {
		t.Fatalf("real swap did not restore held rule: old=%p closed=%v new=%p healthy=%v version=%d held=(%d,%q)",
			heldRuntime, heldRuntime.closed.Load(), recovered, recovered.healthy(), recovered.version,
			m.lastHeldAckVersion, m.lastHeldAckKey)
	}
	if m.running[normal.RuleCode] != normalRuntime || !normalRuntime.healthy() {
		t.Fatal("normal rule runtime was restarted during held-rule recovery")
	}
}
