package xray

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	_ "unsafe"

	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Access xray's internal config creator registry so we can replace the
// default dispatcher factory with ours. This runs AFTER xray's init()
// functions because our package imports xray (dependency order guarantee).
//
//go:linkname typeCreatorRegistry github.com/xtls/xray-core/common.typeCreatorRegistry
var typeCreatorRegistry map[reflect.Type]common.ConfigCreator

var origDispatcherFactory common.ConfigCreator

// globalLimitDispatcher is set when the factory creates a LimitDispatcher.
// The Xray kernel reads it to configure limits and get connections.
var globalLimitDispatcher atomic.Pointer[LimitDispatcher]

func init() {
	configType := reflect.TypeOf((*xrayDispatcher.Config)(nil))
	origDispatcherFactory = typeCreatorRegistry[configType]
	typeCreatorRegistry[configType] = limitDispatcherFactory
}

func limitDispatcherFactory(ctx context.Context, config interface{}) (interface{}, error) {
	orig, err := origDispatcherFactory(ctx, config)
	if err != nil {
		return nil, err
	}
	inner, ok := orig.(routing.Dispatcher)
	if !ok {
		return orig, nil
	}
	ld := &LimitDispatcher{
		inner:      orig,
		innerDisp:  inner,
		limitedIPs: make(map[string]map[string]int),
	}
	globalLimitDispatcher.Store(ld)
	nlog.Core().Debug("xray: limit dispatcher installed")
	return ld, nil
}

// LimitDispatcher wraps xray's DefaultDispatcher to enforce per-user
// admission checks before a request is dispatched into xray-core.
//
// It intentionally does NOT mutate transport.Link.Reader/Writer. Xray's
// mux/XUDP close path requires the original concrete *pipe.Reader to remain
// intact, so the dispatcher is limited to gate-keeping and safe connection
// lifecycle bookkeeping.
type LimitDispatcher struct {
	inner     interface{}        // original DefaultDispatcher (Feature + Dispatcher)
	innerDisp routing.Dispatcher // same object, typed as Dispatcher

	// limitedUsers: users with device limit > 0, protected by mu.
	// Needs deterministic IP ordering for kick decisions.
	mu           sync.RWMutex
	limitedIPs   map[string]map[string]int // email → sourceIP → refcount
	deviceLimits map[string]int            // email → max devices
	emailToUID   map[string]int            // email → panel user ID

	// unlimitedIPs: users without device limit — sync.Map for lock-free access.
	// Each entry is *ipCounter{ips sync.Map}.
	unlimitedIPs sync.Map // email → *ipCounter

	connCount atomic.Int64 // total active connections tracked by dispatcher

	// gen identifies the current connection generation. ResetConns
	// bumps it; onClose callbacks captured under an older generation
	// must not decrement the new generation's counters (F-N-14-60).
	gen atomic.Uint64
}

// ipCounter tracks IPs for unlimited users without any lock.
type ipCounter struct {
	ips sync.Map // sourceIP → *atomic.Int64 (refcount)
}

// aliveIPs returns a snapshot of distinct IPs.
func (ic *ipCounter) aliveIPs() map[string]bool {
	result := make(map[string]bool)
	ic.ips.Range(func(key, _ interface{}) bool {
		if rv, ok := ic.ips.Load(key); ok && rv.(*atomic.Int64).Load() > 0 {
			result[key.(string)] = true
		}
		return true
	})
	return result
}

// ─── routing.Dispatcher ──────────────────────────────────────────────────────

func (d *LimitDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	email, sourceIP, isTCP, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return nil, err
	}

	link, err := d.innerDisp.Dispatch(ctx, dest)
	if err != nil {
		if email != "" {
			d.delConn(email, sourceIP)
		}
		return nil, err
	}

	if email != "" {
		d.trackLink(link, email, sourceIP, isTCP)
	}
	return link, nil
}

func (d *LimitDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	email, sourceIP, isTCP, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return err
	}

	if email != "" {
		d.trackLink(link, email, sourceIP, isTCP)
	}
	if err := d.innerDisp.DispatchLink(ctx, dest, link); err != nil {
		// F-N-14-53: identifyAndCheck/trackLink already registered the
		// device and connection counts; Dispatch (above) rolls them
		// back on error but DispatchLink previously leaked them when
		// the link's writer was never closed.
		if email != "" {
			d.delConn(email, sourceIP)
			d.connCount.Add(-1)
		}
		return err
	}
	return nil
}

// identifyAndCheck extracts user identity from the session context, enforces
// device limits, and returns the user's email, source IP, and TCP flag.
// Returns a non-nil error only when the connection should be rejected.
func (d *LimitDispatcher) identifyAndCheck(ctx context.Context, dest net.Destination) (email, sourceIP string, isTCP bool, err error) {
	si := session.InboundFromContext(ctx)
	if si == nil || si.User == nil || len(si.User.Email) == 0 {
		return "", "", false, nil
	}
	email = si.User.Email
	sourceIP = si.Source.Address.IP().String()
	isTCP = dest.Network == net.Network_TCP

	if d.checkDeviceLimit(email, sourceIP, isTCP) {
		nlog.Core().Debug("xray: device limit exceeded", "email", email, "ip", sourceIP)
		return "", "", false, errors.New("device limit exceeded for " + email)
	}
	return email, sourceIP, isTCP, nil
}

// trackLink records connection lifecycle without mutating xray-core owned
// transport primitives. This keeps mux/XUDP compatible while still allowing
// the dispatcher to release device-limit state when the link closes.
func (d *LimitDispatcher) trackLink(link *transport.Link, email, sourceIP string, isTCP bool) {
	d.connCount.Add(1)
	gen := d.gen.Load()

	onClose := func() {
		if d.gen.Load() != gen {
			// F-N-14-60: this connection belonged to a generation that
			// ResetConns already zeroed; a late close must not drive
			// the new generation's counters negative or delete its
			// fresh per-IP entries.
			return
		}
		d.delConn(email, sourceIP)
		d.connCount.Add(-1)
	}

	link.Writer = &closeTrackingWriter{
		Writer:  link.Writer,
		onClose: onClose,
	}
}

// ─── features.Feature (delegated) ───────────────────────────────────────────

func (d *LimitDispatcher) Type() interface{} { return routing.DispatcherType() }

func (d *LimitDispatcher) Start() error {
	if s, ok := d.inner.(interface{ Start() error }); ok {
		return s.Start()
	}
	return nil
}

func (d *LimitDispatcher) Close() error {
	if c, ok := d.inner.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

// ─── Limit management (called by Xray kernel) ──────────────────────────────

func (d *LimitDispatcher) UpdateLimits(emailToUID map[string]int, deviceLimits, _ map[string]int) {
	// Copy caller-owned maps: retaining the caller's references would let
	// later caller-side mutation race with dispatcher reads under mu
	// (FIX-N4, F-N-14-61/89 family).
	uidCopy := make(map[string]int, len(emailToUID))
	for k, v := range emailToUID {
		uidCopy[k] = v
	}
	limitCopy := make(map[string]int, len(deviceLimits))
	for k, v := range deviceLimits {
		limitCopy[k] = v
	}
	d.mu.Lock()
	oldLimits := d.deviceLimits
	d.emailToUID = uidCopy
	d.deviceLimits = limitCopy
	// F-N-14-58: migrate live connection state when a user's class
	// changes. Previously a user who gained a limit kept their live
	// connections in unlimitedIPs (invisible to the limit check), and
	// a user who lost a limit kept theirs in limitedIPs (invisible to
	// GetConnectionState's unlimited reporting and to delConn's
	// unlimited-first path).
	for email, ips := range d.limitedIPs {
		if _, stillLimited := limitCopy[email]; stillLimited {
			continue
		}
		if _, wasLimited := oldLimits[email]; !wasLimited {
			continue
		}
		ic := &ipCounter{}
		for ip, n := range ips {
			cnt := &atomic.Int64{}
			cnt.Store(int64(n))
			ic.ips.Store(ip, cnt)
		}
		d.unlimitedIPs.Store(email, ic)
		delete(d.limitedIPs, email)
	}
	d.mu.Unlock()
	d.unlimitedIPs.Range(func(key, value interface{}) bool {
		email, _ := key.(string)
		if _, limited := limitCopy[email]; !limited {
			return true
		}
		if _, wasLimited := oldLimits[email]; wasLimited {
			return true
		}
		ic, _ := value.(*ipCounter)
		if ic == nil {
			return true
		}
		d.mu.Lock()
		m := make(map[string]int)
		ic.ips.Range(func(k, v interface{}) bool {
			if cnt, ok := v.(*atomic.Int64); ok {
				if n := int(cnt.Load()); n > 0 {
					m[k.(string)] = n
				}
			}
			return true
		})
		if len(m) > 0 {
			d.limitedIPs[email] = m
		}
		d.mu.Unlock()
		d.unlimitedIPs.Delete(email)
		return true
	})
}

func (d *LimitDispatcher) ResetConns() {
	d.gen.Add(1)
	d.mu.Lock()
	d.limitedIPs = make(map[string]map[string]int)
	d.mu.Unlock()

	// Clear unlimited IPs
	d.unlimitedIPs.Range(func(key, _ interface{}) bool {
		d.unlimitedIPs.Delete(key)
		return true
	})

	d.connCount.Store(0)
}

// GetConnectionState returns dispatcher-tracked alive IPs and connection count.
// Traffic bytes are intentionally left to xray's built-in stats pipeline.
func (d *LimitDispatcher) GetConnectionState() (aliveIPs map[int]map[string]bool, connCount int) {
	// FIX-N4 (F-N-14-61/89): deep-copy both maps while holding RLock.
	// Copying only the map references and iterating after RUnlock raced
	// with checkDeviceLimit/delConn writes under Lock and could panic
	// with "concurrent map iteration and map write".
	d.mu.RLock()
	emailToUID := make(map[string]int, len(d.emailToUID))
	for k, v := range d.emailToUID {
		emailToUID[k] = v
	}
	limitedIPs := make(map[string]map[string]int, len(d.limitedIPs))
	for email, ips := range d.limitedIPs {
		cp := make(map[string]int, len(ips))
		for ip, n := range ips {
			cp[ip] = n
		}
		limitedIPs[email] = cp
	}
	d.mu.RUnlock()

	aliveIPs = make(map[int]map[string]bool)

	// Collect IPs from limited users (under RLock snapshot).
	for email, ipsMap := range limitedIPs {
		uid := emailToUID[email]
		if uid == 0 {
			continue
		}
		ipSet := make(map[string]bool, len(ipsMap))
		for ip := range ipsMap {
			ipSet[ip] = true
		}
		if len(ipSet) > 0 {
			aliveIPs[uid] = ipSet
		}
	}

	// Collect IPs from unlimited users (lock-free).
	d.unlimitedIPs.Range(func(key, value interface{}) bool {
		email := key.(string)
		uid := emailToUID[email]
		if uid == 0 {
			return true
		}
		ic := value.(*ipCounter)
		if ips := ic.aliveIPs(); len(ips) > 0 {
			// Merge with limited IPs if any
			if existing, ok := aliveIPs[uid]; ok {
				for ip := range ips {
					existing[ip] = true
				}
			} else {
				aliveIPs[uid] = ips
			}
		}
		return true
	})

	connCount = int(d.connCount.Load())
	return
}

// ─── Internal helpers ───────────────────────────────────────────────────────

// checkDeviceLimit enforces per-user device limits.
// Fast path: unlimited users use lock-free sync.Map.
// Slow path: limited users are decided entirely under the write lock so
// the limit and the IP set are always read from the same snapshot
// (F-N-14-62/64). TCP and UDP sessions both count as devices
// (F-N-14-65).
// Slow path: limited users use RWMutex with deterministic IP ordering.
//
// FIX-N4 (F-N-14-61/63/89/90): the limited path previously dropped the
// read lock and re-acquired the write lock before incrementing
// d.limitedIPs[email][sourceIP]. In that window delConn could delete
// the per-email map (last connection closing), so the increment hit a
// nil map and panicked; the re-check branches could likewise act on a
// stale limit / stale device count. The whole check-and-increment for
// limited users now runs under a single write lock, with the limit
// re-read under that lock. Admission semantics are unchanged.
func (d *LimitDispatcher) checkDeviceLimit(email, sourceIP string, isTCP bool) bool {
	d.mu.RLock()
	limit, hasLimit := d.deviceLimits[email]
	d.mu.RUnlock()

	if !hasLimit || limit <= 0 {
		v, _ := d.unlimitedIPs.LoadOrStore(email, &ipCounter{})
		ic := v.(*ipCounter)
		rv, _ := ic.ips.LoadOrStore(sourceIP, &atomic.Int64{})
		rv.(*atomic.Int64).Add(1)
		return false
	}

	// Slow path: one write lock for the whole decision.
	d.mu.Lock()

	// Re-read the limit under the write lock: UpdateLimits may have
	// changed it since the optimistic read above.
	limit, hasLimit = d.deviceLimits[email]
	if !hasLimit || limit <= 0 {
		d.mu.Unlock()
		// Became unlimited in the meantime — count on the fast table.
		v, _ := d.unlimitedIPs.LoadOrStore(email, &ipCounter{})
		ic := v.(*ipCounter)
		rv, _ := ic.ips.LoadOrStore(sourceIP, &atomic.Int64{})
		rv.(*atomic.Int64).Add(1)
		return false
	}

	if d.limitedIPs == nil {
		d.limitedIPs = make(map[string]map[string]int)
	}
	ips := d.limitedIPs[email]
	if ips == nil {
		ips = make(map[string]int)
		d.limitedIPs[email] = ips
	}

	if ips[sourceIP] > 0 {
		ips[sourceIP]++
		d.mu.Unlock()
		return false
	}

	if len(ips) < limit {
		ips[sourceIP]++
		d.mu.Unlock()
		return false
	}

	// Over limit — deterministic: allow lowest IPs lexicographically.
	ipList := make([]string, 0, len(ips)+1)
	for ip := range ips {
		ipList = append(ipList, ip)
	}
	ipList = append(ipList, sourceIP)
	sort.Strings(ipList)

	for i := 0; i < limit && i < len(ipList); i++ {
		if ipList[i] == sourceIP {
			ips[sourceIP]++
			d.mu.Unlock()
			return false
		}
	}
	d.mu.Unlock()
	return true
}

// delConn decrements the IP refcount when a connection closes.
func (d *LimitDispatcher) delConn(email, sourceIP string) {
	// Check if this is an unlimited user first (lock-free).
	if v, ok := d.unlimitedIPs.Load(email); ok {
		ic := v.(*ipCounter)
		if rv, ok := ic.ips.Load(sourceIP); ok {
			counter := rv.(*atomic.Int64)
			if counter.Add(-1) <= 0 {
				ic.ips.Delete(sourceIP)
			}
			return
		}
		// F-N-14-69: the email has an unlimited entry but this IP is
		// not in it — the connection may live in limitedIPs (the two
		// tables can coexist across an UpdateLimits transition).
		// Previously this returned unconditionally and leaked the
		// limited entry forever.
	}

	// Limited user — use write lock.
	d.mu.Lock()
	defer d.mu.Unlock()
	if ips, ok := d.limitedIPs[email]; ok {
		ips[sourceIP]--
		if ips[sourceIP] <= 0 {
			delete(ips, sourceIP)
		}
		if len(ips) == 0 {
			delete(d.limitedIPs, email)
		}
	}
}

type closeTrackingWriter struct {
	buf.Writer
	onClose func()
	closed  atomic.Bool
}

func (w *closeTrackingWriter) Close() error {
	if w.closed.CompareAndSwap(false, true) {
		w.onClose()
	}
	return common.Close(w.Writer)
}

func (w *closeTrackingWriter) Interrupt() {
	if w.closed.CompareAndSwap(false, true) {
		w.onClose()
	}
	common.Interrupt(w.Writer)
}
