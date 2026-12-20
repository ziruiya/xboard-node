package singbox

import (
	"context"
	"io"
	"maps"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	singBufio "github.com/sagernet/sing/common/bufio"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/diagnostics"
	"github.com/cedar2025/xboard-node/internal/log3"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// ipPool caches ipSnapshot maps to reduce allocations.
var ipPool = sync.Pool{
	New: func() interface{} {
		return make(map[string]struct{}, 16)
	},
}

// ─── Per-user statistics ────────────────────────────────────────────────────

// trafficCounters are shared across successive routers for a single kernel.
type trafficCounters struct {
	mu    sync.Mutex
	users map[int]*userTraffic
}

type userTraffic struct {
	upload   atomic.Int64
	download atomic.Int64
}

func (t *trafficCounters) forUser(uid int) *userTraffic {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.users == nil {
		t.users = make(map[int]*userTraffic)
	}
	if t.users[uid] == nil {
		t.users[uid] = new(userTraffic)
	}
	return t.users[uid]
}

func (t *trafficCounters) totals() map[int][2]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	totals := make(map[int][2]int64, len(t.users))
	for uid, counter := range t.users {
		if up, down := counter.upload.Load(), counter.download.Load(); up > 0 || down > 0 {
			totals[uid] = [2]int64{up, down}
		}
	}
	return totals
}

// userStats combines shared counters with generation-local live connection state.
type userStats struct {
	*userTraffic

	mu        sync.RWMutex   // RWMutex for concurrent reads
	ips       map[string]int // sourceIP → refcount (number of active conns from that IP)
	connCount int            // total active connections
}

// addConn registers a new connection from sourceIP.
func (u *userStats) addConn(sourceIP string) {
	u.mu.Lock()
	u.connCount++
	u.ips[sourceIP]++
	u.mu.Unlock()
}

// removeConn unregisters a connection from sourceIP.
func (u *userStats) removeConn(sourceIP string) {
	u.mu.Lock()
	u.connCount--
	u.ips[sourceIP]--
	if u.ips[sourceIP] <= 0 {
		delete(u.ips, sourceIP)
	}
	u.mu.Unlock()
}

// distinctIPs returns the number of distinct IPs currently connected.
func (u *userStats) distinctIPs() int {
	u.mu.Lock()
	n := len(u.ips)
	u.mu.Unlock()
	return n
}

// ipSnapshot returns a pooled copy of the current IP set.
func (u *userStats) ipSnapshot() map[string]struct{} {
	cp := ipPool.Get().(map[string]struct{})
	for k := range cp {
		delete(cp, k)
	}
	u.mu.Lock()
	for ip := range u.ips {
		cp[ip] = struct{}{}
	}
	u.mu.Unlock()
	return cp
}

// releaseIPSnapshot returns the snapshot to pool.
// Large maps are discarded to prevent memory bloat.
func releaseIPSnapshot(m map[string]struct{}) {
	// Discard large maps to prevent pool memory bloat
	if len(m) > 64 {
		return
	}
	ipPool.Put(m)
}

// aliveIPList returns the set of alive IPs as a boolean map (for reporting).
func (u *userStats) aliveIPList() map[string]bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ips) == 0 {
		return nil
	}
	result := make(map[string]bool, len(u.ips))
	for ip := range u.ips {
		result[ip] = true
	}
	return result
}

// ─── ConnTracker ────────────────────────────────────────────────────────────

// ConnTracker provides per-user traffic counting, alive IP tracking, device
// limit gate-keeping, and per-user speed limiting for the sing-box kernel.
//
// Traffic sampling uses per-user counters. Live connection references are kept
// separately for targeted TCP and UDP revocation.
//
// The per-connection wrapper (trackedConn) is still needed for:
//   - Hooking into sing's ReadCounter/WriteCounter for zero-copy byte counting
//   - Close callback to decrement IP refcounts
//   - Per-connection rate limit token accumulation (amortized WaitN)
type ConnTracker struct {
	diagnostics *diagnostics.Collector
	destlog     *log3.Aggregator
	traffic     *trafficCounters
	usersMu     sync.RWMutex
	users       map[int]*userStats // userID → stats
	uuidMap     map[string]int     // UUID → userID (for lookup in RoutedConnection)
	connMap     map[string]connRef // connID → live connection

	idCounter atomic.Int64

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	speedLimitFunc atomic.Pointer[func(uuid string) *rate.Limiter]

	// deviceLimitFunc resolves a user UUID to their device limit.
	deviceLimitFunc atomic.Pointer[func(uuid string) (int, bool)]

	// Multi-node device state from panel
	globalDevices    map[int]map[string]bool // userID → IP → exists
	globalMu         sync.RWMutex
	globalLastUpdate time.Time
}

// NewConnTracker creates a tracker.
type connRef struct {
	uuid string
	conn io.Closer
}

func NewConnTracker(_ int) *ConnTracker {
	return &ConnTracker{
		traffic:       new(trafficCounters),
		users:         make(map[int]*userStats),
		uuidMap:       make(map[string]int),
		connMap:       make(map[string]connRef),
		globalDevices: make(map[int]map[string]bool),
	}
}

// SetSpeedLimitFunc configures the per-user speed limit lookup.
func (t *ConnTracker) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	t.speedLimitFunc.Store(&fn)
}

// limiterFor resolves the CURRENT limiter for a user at call time.
//
// G1-R1 P0-01: tracked connections resolve their limiter through this
// method on EVERY rate-limit operation instead of capturing a
// *rate.Limiter pointer at connection setup. A connection established
// while the user was unlimited therefore starts honouring a governance
// limit the moment the tracker publishes the bucket, and a released
// user stops being throttled on the same connection as soon as the
// bucket disappears — no connection teardown required, and no other
// user's connections are touched.
func (t *ConnTracker) limiterFor(uuid string) *rate.Limiter {
	if slf := t.speedLimitFunc.Load(); slf != nil {
		return (*slf)(uuid)
	}
	return nil
}

// SetDeviceLimitFunc configures the per-user device limit lookup for gate-keeping.
func (t *ConnTracker) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	t.deviceLimitFunc.Store(&fn)
}

// SetUserMap replaces the UUID→userID mapping and ensures per-user stats
// structs exist for all users. Old users that are no longer present keep
// their stats until their connections drain.
func (t *ConnTracker) SetUserMap(m map[string]int) {
	t.usersMu.Lock()
	var revoked []io.Closer
	if !maps.Equal(t.uuidMap, m) {
		for id, ref := range t.connMap {
			uid, authorized := m[ref.uuid]
			if ref.uuid != "" && (!authorized || uid != t.uuidMap[ref.uuid]) {
				revoked = append(revoked, ref.conn)
				delete(t.connMap, id)
			}
		}
	}
	t.uuidMap = m
	for _, uid := range m {
		if _, ok := t.users[uid]; !ok {
			t.users[uid] = &userStats{userTraffic: t.traffic.forUser(uid), ips: make(map[string]int)}
		}
	}
	t.usersMu.Unlock()
	for _, conn := range revoked {
		setTrackedPolicyClose(conn)
		conn.Close()
	}
}

// UpdateGlobalDevices syncs global device state from panel.
func (t *ConnTracker) UpdateGlobalDevices(users map[int][]string) {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool, len(users))
	for uid, ips := range users {
		m := make(map[string]bool, len(ips))
		for _, ip := range ips {
			m[ip] = true
		}
		t.globalDevices[uid] = m
	}
	t.globalLastUpdate = time.Now()
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state updated", "users", len(users))
}

// ClearGlobalDevices resets global device state (on WS disconnect).
func (t *ConnTracker) ClearGlobalDevices() {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool)
	t.globalLastUpdate = time.Time{}
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state cleared")
}

// ─── adapter.ConnectionTracker ──────────────────────────────────────────────

// RoutedConnection wraps a TCP conn to count bytes per-user, track IPs,
// and optionally rate-limit. Gate-keeps device limits at connection time.
func reflectionString(v reflect.Value, names ...string) string {
	if !v.IsValid() {
		return ""
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return ""
	}
	for _, name := range names {
		f := v.FieldByName(name)
		if f.IsValid() && f.Kind() == reflect.String {
			return f.String()
		}
	}
	return ""
}

func metadataDomain(metadata adapter.InboundContext) string {
	v := reflect.ValueOf(metadata)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	f := v.FieldByName("Domain")
	if f.IsValid() && f.Kind() == reflect.String {
		return strings.TrimSuffix(strings.ToLower(f.String()), ".")
	}
	return ""
}

func metadataProtocol(metadata adapter.InboundContext) string {
	v := reflect.ValueOf(metadata)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	f := v.FieldByName("Protocol")
	if f.IsValid() && f.Kind() == reflect.String {
		return strings.ToLower(f.String())
	}
	return ""
}

func (t *ConnTracker) registerDestlog(uid int, metadata adapter.InboundContext) log3.Observation {
	if t.destlog == nil {
		return log3.Observation{}
	}
	destDomain := ""
	destIP := ""
	port := 0
	dest := metadata.Destination
	fqdn := reflectionString(reflect.ValueOf(dest), "Fqdn", "FQDN", "Domain")
	if fqdn != "" {
		destDomain = strings.ToLower(strings.TrimSuffix(fqdn, "."))
	}
	if metadata.Destination.Addr.IsValid() {
		destIP = metadata.Destination.Addr.String()
		port = int(metadata.Destination.Port)
	}
	port = int(metadata.Destination.Port)
	obs := log3.Observation{Window: time.Now(), UserID: uid, DestDomain: destDomain, DestIP: destIP, DestPort: port, Sessions: 1, EvidenceQuality: 1}
	if destDomain != "" {
		obs.FactSource = "requested_domain"
		var ips []string
		for _, addr := range metadata.DestinationAddresses {
			if addr.IsValid() {
				s := addr.String()
				ips = append(ips, s)
			}
		}
		obs.ResolvedIPs = ips
	} else if destIP != "" {
		obs.FactSource = "requested_ip"
		domain := metadataDomain(metadata)
		if domain != "" {
			proto := metadataProtocol(metadata)
			if strings.Contains(proto, "dns") {
				obs.FactSource = "dns_query"
				obs.DestDomain = domain
				obs.DestIP = ""
			} else {
				obs.FactSource = "sni_observed"
				obs.DestDomain = domain
			}
		}
	}
	t.destlog.Record(obs)
	return obs
}

func (t *ConnTracker) RoutedConnection(
	ctx context.Context, conn net.Conn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) net.Conn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	t.usersMu.RUnlock()

	target := metadata.Destination.Addr
	if !target.IsValid() && len(metadata.DestinationAddresses) > 0 {
		target = metadata.DestinationAddresses[0]
	}
	var diagnostic *diagnostics.Session
	if metadata.Destination.IsFqdn() {
		diagnostic = t.diagnostics.OpenDomain(uid, metadata.Source.Addr, target, false, metadata.Destination.Port, metadata.Destination.Fqdn)
	} else {
		diagnostic = t.diagnostics.Open(uid, metadata.Source.Addr, target, false, metadata.Destination.Port)
	}
	log3Obs := t.registerDestlog(uid, metadata)

	// Device limit gate-keeping
	if dlf := t.deviceLimitFunc.Load(); dlf != nil {
		if limit, hasLimit := (*dlf)(uuid); hasLimit {
			if t.checkDeviceGate(us, uid, sourceIP, limit) {
				nlog.Core().Info("singbox: device limit gate-keep, rejecting connection",
					"user_id", uid, "ip", sourceIP, "limit", limit)
				// Local policy rejection before any outbound setup was
				// attempted: not a connect error.
				diagnostic.CloseWithReason(diagnostics.ReasonPolicy)
				conn.Close()
				return conn
			}
		}
	}

	// Register connection
	if us != nil {
		us.addConn(sourceIP)
	}

	connID := t.nextID()

	tracked := &trackedConn{
		Conn:       conn,
		tracker:    t,
		us:         us,
		userID:     uid,
		uuid:       uuid,
		connID:     connID,
		sourceIP:   sourceIP,
		ctx:        ctx,
		diagnostic: diagnostic,
		log3Obs:    log3Obs,
	}
	if !t.registerConn(uuid, uid, connID, tracked) {
		tracked.Close()
	}
	return tracked
}

// RoutedPacketConnection wraps and tracks authenticated UDP flows.
func (t *ConnTracker) RoutedPacketConnection(
	ctx context.Context, conn N.PacketConn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) N.PacketConn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	t.usersMu.RUnlock()

	conn = t.recordSniffedDNSQuery(uid, metadata, conn)

	target := metadata.Destination.Addr
	if !target.IsValid() && len(metadata.DestinationAddresses) > 0 {
		target = metadata.DestinationAddresses[0]
	}
	var diagnostic *diagnostics.Session
	if metadata.Destination.IsFqdn() {
		diagnostic = t.diagnostics.OpenDomain(uid, metadata.Source.Addr, target, true, metadata.Destination.Port, metadata.Destination.Fqdn)
	} else {
		diagnostic = t.diagnostics.Open(uid, metadata.Source.Addr, target, true, metadata.Destination.Port)
	}
	log3Obs := t.registerDestlog(uid, metadata)

	// Device limit gate-keeping
	if dlf := t.deviceLimitFunc.Load(); dlf != nil {
		if limit, hasLimit := (*dlf)(uuid); hasLimit {
			if t.checkDeviceGate(us, uid, sourceIP, limit) {
				nlog.Core().Info("singbox: device limit gate-keep, rejecting UDP connection",
					"user_id", uid, "ip", sourceIP, "limit", limit)
				// Local policy rejection before any outbound setup was
				// attempted: not a connect error.
				diagnostic.CloseWithReason(diagnostics.ReasonPolicy)
				conn.Close()
				return conn
			}
		}
	}

	if us != nil {
		us.addConn(sourceIP)
	}

	connID := t.nextID()

	tracked := &trackedPacketConn{
		PacketConn: conn,
		tracker:    t,
		us:         us,
		userID:     uid,
		uuid:       uuid,
		connID:     connID,
		sourceIP:   sourceIP,
		ctx:        ctx,
		diagnostic: diagnostic,
		log3Obs:    log3Obs,
	}
	if !t.registerConn(uuid, uid, connID, tracked) {
		tracked.Close()
	}
	return tracked
}

// Recheck authorization under the same lock that publishes revocations.
func (t *ConnTracker) registerConn(uuid string, uid int, id string, conn io.Closer) bool {
	t.usersMu.Lock()
	defer t.usersMu.Unlock()
	current, authorized := t.uuidMap[uuid]
	if uuid != "" && (!authorized || current != uid) {
		return false
	}
	t.connMap[id] = connRef{uuid: uuid, conn: conn}
	return true
}

// checkDeviceGate rejects connections exceeding device limit.
// Strategy: merge local + global state when fresh; local-only when stale.
func (t *ConnTracker) checkDeviceGate(us *userStats, userID int, sourceIP string, limit int) bool {
	if us == nil || limit <= 0 {
		return false
	}

	us.mu.RLock()
	localIPs := make(map[string]bool, len(us.ips))
	for ip := range us.ips {
		localIPs[ip] = true
	}
	localCount := len(us.ips)
	us.mu.RUnlock()

	// Already known locally
	if localIPs[sourceIP] {
		return false
	}

	// Check global state freshness
	t.globalMu.RLock()
	globalStale := time.Since(t.globalLastUpdate) > 60*time.Second
	globalIPs := t.globalDevices[userID]
	t.globalMu.RUnlock()

	// Stale or missing global state → local-only check
	if globalStale || globalIPs == nil {
		if localCount < limit {
			return false
		}
		ipList := make([]string, 0, localCount+1)
		for ip := range localIPs {
			ipList = append(ipList, ip)
		}
		ipList = append(ipList, sourceIP)
		sort.Strings(ipList)
		for i := 0; i < limit && i < len(ipList); i++ {
			if ipList[i] == sourceIP {
				return false
			}
		}
		nlog.Core().Debug("device limit: local over limit, rejecting",
			"userID", userID, "ip", sourceIP, "localIPs", localCount, "limit", limit)
		return true
	}

	// Known globally (from other node)
	if globalIPs[sourceIP] {
		return false
	}

	// Merge local + global
	allIPs := make(map[string]bool)
	for ip := range localIPs {
		allIPs[ip] = true
	}
	for ip := range globalIPs {
		allIPs[ip] = true
	}

	if len(allIPs) < limit {
		return false
	}

	// Over limit → lexicographic selection
	ipList := make([]string, 0, len(allIPs)+1)
	for ip := range allIPs {
		ipList = append(ipList, ip)
	}
	ipList = append(ipList, sourceIP)
	sort.Strings(ipList)

	for i := 0; i < limit && i < len(ipList); i++ {
		if ipList[i] == sourceIP {
			return false
		}
	}
	nlog.Core().Debug("device limit: total over limit, rejecting",
		"userID", userID, "ip", sourceIP, "totalIPs", len(allIPs), "limit", limit)
	return true
}

func (t *ConnTracker) nextID() string {
	return "sb-" + formatInt36(t.idCounter.Add(1))
}

func formatInt36(n int64) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	if n == 0 {
		return "0"
	}
	var buf [13]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n%36]
		n /= 36
	}
	return string(buf[i:])
}

// ─── Public API ─────────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic and alive IPs.
// This is O(users), not O(connections).
func (t *ConnTracker) GetUserTraffic() (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	t.usersMu.RLock()
	traffic = t.traffic.totals()
	aliveIPs = make(map[int]map[string]bool, len(t.users))
	for uid, us := range t.users {
		ips := us.aliveIPList()
		if ips != nil {
			aliveIPs[uid] = ips
		}

		us.mu.Lock()
		connCount += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return
}

// CloseByID force-closes a connection by its ID.
func (t *ConnTracker) CloseByID(id string) bool {
	t.usersMu.RLock()
	conn, ok := t.connMap[id]
	t.usersMu.RUnlock()
	if !ok {
		return false
	}
	conn.conn.Close()
	return true
}

// CloseByUUID force-closes ALL connections for a given user UUID.
func (t *ConnTracker) CloseByUUID(uuid string) int {
	t.usersMu.RLock()
	var targets []io.Closer
	for _, ref := range t.connMap {
		if ref.uuid == uuid {
			targets = append(targets, ref.conn)
		}
	}
	t.usersMu.RUnlock()
	for _, conn := range targets {
		setTrackedPolicyClose(conn)
		conn.Close()
	}
	return len(targets)
}

// setTrackedPolicyClose marks a tracked connection as policy-converged
// before Close is invoked. Set-before-close is intentionally atomic:
// Close observes the flag, but a close that wins the race before the set
// is already in progress and remains outside the policy-close classification.
func setTrackedPolicyClose(conn io.Closer) {
	switch tracked := conn.(type) {
	case *trackedConn:
		tracked.policyClose.Store(true)
	case *trackedPacketConn:
		tracked.policyClose.Store(true)
	}
}

// ActiveCount returns the total number of active connections.
func (t *ConnTracker) ActiveCount() int {
	t.usersMu.RLock()
	total := 0
	for _, us := range t.users {
		us.mu.Lock()
		total += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return total
}

// removeConnRef removes the connection reference from connMap on close.
func (t *ConnTracker) removeConnRef(connID string) {
	t.usersMu.Lock()
	delete(t.connMap, connID)
	t.usersMu.Unlock()
}

// ─── trackedConn (TCP) ──────────────────────────────────────────────────────

// waitForTokens paces n bytes against lim: instant when tokens are
// available, otherwise it waits — in burst-sized chunks — until the
// bucket refills, honouring ctx cancellation.
//
// G1-R1 P0-04: the previous AllowN→ReserveN pattern never checked
// Reservation.OK(). For a single request larger than the bucket burst
// (routine once governance lowers the burst to 102,400 bytes),
// ReserveN returns an invalid reservation whose Delay() is infinite,
// so the caller waited forever instead of streaming at the configured
// rate. Chunking every request to at most Burst() keeps each WaitN
// valid; nothing is truncated, dropped or uncounted — the caller
// simply blocks, exactly as the sub-burst path always did.
//
// G1-R2 P0-04-R1: governance is a DYNAMIC change of both limit and
// burst, so the burst is re-read for every chunk. If the burst
// shrinks below the in-flight chunk size, WaitN fails immediately
// with an over-burst error that is NOT a cancellation: the loop
// re-chunks against the current burst and keeps pacing the
// remainder — it never silently abandons the wait. Only context
// cancellation (or a limiter that fails repeatedly without any
// progress) is returned to the caller.
func waitForTokens(ctx context.Context, lim *rate.Limiter, n int) error {
	if n <= 0 || lim == nil {
		return nil
	}
	if lim.AllowN(time.Now(), n) {
		return nil
	}
	remaining := n
	stalled := 0
	for remaining > 0 {
		burst := lim.Burst()
		if burst <= 0 {
			burst = remaining
		}
		chunk := remaining
		if chunk > burst {
			chunk = burst
		}
		if err := lim.WaitN(ctx, chunk); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Non-cancellation failure (burst shrank under the
			// chunk): re-chunk and continue. Bail out only if
			// the limiter fails repeatedly with zero progress.
			if stalled++; stalled >= 3 {
				return err
			}
			continue
		}
		stalled = 0
		remaining -= chunk
	}
	return nil
}

// paceCounted paces a zero-copy counted chunk. The CountFunc
// signature has no error return: context cancellation (connection
// teardown) ends the wait quietly by design. Any OTHER pacing
// failure means the limiter failed repeatedly without progress and
// this chunk's pacing was NOT completed: recording the failure is
// not enforcement, and letting the connection carry on unpaced
// would silently void the limit. The failure is therefore logged
// AND handed to onPacingFailure, which converges the owning
// connection abnormally (closes it) — G1-R3 P0-04-R2. A typical
// trigger is WaitN refusing a wait that would exceed the context
// deadline: it errors immediately while ctx.Err() is still nil, so
// no amount of retrying inside waitForTokens can complete it.
func paceCounted(ctx context.Context, lim *rate.Limiter, n int64, userID int, onPacingFailure func(err error)) {
	if err := waitForTokens(ctx, lim, int(n)); err != nil && ctx.Err() == nil {
		nlog.Core().Warn("singbox: rate-limit pacing failed on counted path, closing connection",
			"user_id", userID, "bytes", n, "err", err)
		if onPacingFailure != nil {
			onPacingFailure(err)
		}
	}
}

// RateLimitedWriter wraps a Writer with non-blocking rate limiting.
// Uses AllowN for instant checks and context-aware waiting when needed.
type RateLimitedWriter struct {
	writer  io.Writer
	limiter *rate.Limiter
	ctx     context.Context
}

// Write implements io.Writer with rate limiting. The full buffer
// is written in burst-sized chunks (G1-R2 P0-04-R1): the previous
// truncate-to-burst behaviour could return n < len(b) with a nil
// error, violating the io.Writer contract.
func (w *RateLimitedWriter) Write(b []byte) (int, error) {
	written := 0
	for written < len(b) {
		chunk := b[written:]
		if w.limiter != nil {
			if burst := w.limiter.Burst(); len(chunk) > burst {
				chunk = chunk[:burst]
			}
			if err := waitForTokens(w.ctx, w.limiter, len(chunk)); err != nil {
				return written, err
			}
		}
		n, err := w.writer.Write(chunk)
		if n > 0 {
			written += n
		}
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

// RateLimitedReadCloser wraps a Reader with non-blocking rate limiting.
type RateLimitedReadCloser struct {
	reader  io.Reader
	limiter *rate.Limiter
	ctx     context.Context
}

// Read implements io.Reader with rate limiting.
func (r *RateLimitedReadCloser) Read(b []byte) (int, error) {
	// Truncate to burst size
	if burst := r.limiter.Burst(); len(b) > burst {
		b = b[:burst]
	}

	n, err := r.reader.Read(b)
	if n > 0 && r.limiter != nil {
		if werr := waitForTokens(r.ctx, r.limiter, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}

type trackedConn struct {
	diagnostic *diagnostics.Session
	net.Conn
	tracker   *ConnTracker
	log3Obs   log3.Observation
	us        *userStats // per-user stats (upload/download atomics + IP tracking)
	userID    int        // user ID for device tracking
	uuid      string     // user UUID for per-operation limiter resolution (P0-01)
	connID    string
	sourceIP  string
	ctx       context.Context
	closeOnce sync.Once
	closeErr  error
	// policyClose is set before a policy-driven Close (pacing convergence
	// or revocation). Atomic set-before-close semantics ensure Close reads
	// the policy reason; a close that completed before the set is unaffected.
	policyClose atomic.Bool
	// setupFailed is set by HandshakeFailure (kernel-signaled outbound
	// setup failure) and cleared by HandshakeSuccess. Close passes it to
	// the diagnostic session as the connect-error signal.
	setupFailed atomic.Bool
}

// Compile-time guarantees that the kernel's handshake callbacks reach us:
// sing-box's connection manager type-asserts the routed connection to
// these interfaces (N.CloseOnHandshakeFailure /
// N.ReportConnHandshakeSuccess in route/conn.go).
var (
	_ N.HandshakeFailure = (*trackedConn)(nil)
	_ N.HandshakeSuccess = (*trackedConn)(nil)
	_ N.HandshakeFailure = (*trackedPacketConn)(nil)
	_ N.HandshakeSuccess = (*trackedPacketConn)(nil)
)

// HandshakeFailure implements N.HandshakeFailure. The connection manager
// calls it when outbound connection setup fails — dial error, upstream
// rejection, or a failed handshake-success report — immediately before
// closing the connection. This is the kernel's own signal that the
// session start failed setup; ordinary closes (peer disconnect, idle,
// revocation) never pass through here. When the wrapped connection
// implements the callback itself, the call is forwarded with its
// semantics and return value preserved (LOG-1-R1 M-03): wrapping must
// not silently truncate an inner connection's handshake handling.
func (c *trackedConn) HandshakeFailure(err error) error {
	c.setupFailed.Store(true)
	if c.tracker != nil && c.tracker.destlog != nil {
		c.tracker.destlog.DialFailure(c.log3Obs)
	}
	if inner, ok := c.Conn.(N.HandshakeFailure); ok {
		return inner.HandshakeFailure(err)
	}
	return nil
}

// HandshakeSuccess implements N.HandshakeSuccess. The connection manager
// calls it once the outbound connection is established, positively
// confirming this session start did not fail setup. Forwarded to the
// wrapped connection when it implements the callback (M-03).
func (c *trackedConn) HandshakeSuccess() error {
	c.setupFailed.Store(false)
	if c.tracker != nil && c.tracker.destlog != nil {
		c.tracker.destlog.Established(c.log3Obs)
	}
	if inner, ok := c.Conn.(N.HandshakeSuccess); ok {
		return inner.HandshakeSuccess()
	}
	return nil
}

// currentLimiter resolves the limiter in force for this connection's
// user right now (see ConnTracker.limiterFor, G1-R1 P0-01).
func (c *trackedConn) currentLimiter() *rate.Limiter {
	if c.tracker == nil {
		return nil
	}
	return c.tracker.limiterFor(c.uuid)
}

func (c *trackedConn) Read(b []byte) (int, error) {
	lim := c.currentLimiter()
	if lim != nil {
		if burst := lim.Burst(); len(b) > burst {
			b = b[:burst]
		}
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.diagnostic.Bytes(int64(n), true)
		if c.tracker != nil && c.tracker.destlog != nil {
			c.tracker.destlog.AddBytes(c.log3Obs, int64(n), 0)
		}
		if c.us != nil {
			c.us.upload.Add(int64(n)) // 从入站读取 = 用户上传
		}
		if lim != nil {
			if werr := waitForTokens(c.ctx, lim, n); werr != nil {
				return n, werr
			}
		}
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	// Apply rate limiting before write, resolved at call time. The
	// full buffer is written in burst-sized chunks (G1-R2
	// P0-04-R1): truncating to one burst and returning a short
	// count with a nil error violated the io.Writer contract.
	lim := c.currentLimiter()
	written := 0
	for written < len(b) {
		chunk := b[written:]
		if lim != nil {
			if burst := lim.Burst(); len(chunk) > burst {
				chunk = chunk[:burst]
			}
			if err := waitForTokens(c.ctx, lim, len(chunk)); err != nil {
				return written, err
			}
		}
		n, err := c.Conn.Write(chunk)
		if n > 0 {
			written += n
			c.diagnostic.Bytes(int64(n), false)
			if c.tracker != nil && c.tracker.destlog != nil {
				c.tracker.destlog.AddBytes(c.log3Obs, 0, int64(n))
			}
			if c.us != nil {
				c.us.download.Add(int64(n)) // 向入站写入 = 用户下载
			}
		}
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func (c *trackedConn) Close() error {
	c.closeOnce.Do(func() {
		if c.diagnostic != nil {
			reason := diagnostics.ReasonEstablished
			if c.policyClose.Load() {
				reason = diagnostics.ReasonPolicy
			} else if c.setupFailed.Load() {
				reason = diagnostics.ReasonDialFail
			}
			c.diagnostic.CloseWithReasonAndSetupFailed(c.setupFailed.Load(), reason)
		}
		c.closeErr = c.Conn.Close()
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
		}
		c.tracker.removeConnRef(c.connID)
	})
	return c.closeErr
}

// makeCountFunc builds a CountFunc for zero-copy byte counting via sing's
// ReadCounter/WriteCounter unwrap interfaces. The limiter is resolved
// per invocation (G1-R1 P0-01): a CountFunc built while the user was
// unlimited still throttles once governance activates mid-connection,
// and stops throttling the moment it is released. Counting always
// happens in full and first — pacing never drops or truncates bytes
// (G1-R1 P0-04 chunked waiting lives in waitForTokens). A
// non-cancellation pacing failure closes this connection (G1-R3
// P0-04-R2): the CountFunc cannot return an error, so abnormal
// convergence is the only way to stop unpaced transmission.
func (c *trackedConn) makeCountFunc(counter *atomic.Int64, upload bool) N.CountFunc {
	return func(n int64) {
		counter.Add(n)
		// FIX-N5 (F-N-12-9): destlog bytes were recorded twice here (the
		// block was a verbatim duplicate); count exactly once.
		if c.tracker != nil && c.tracker.destlog != nil {
			if upload {
				c.tracker.destlog.AddBytes(c.log3Obs, n, 0)
			} else {
				c.tracker.destlog.AddBytes(c.log3Obs, 0, n)
			}
		}
		if c.diagnostic != nil {
			c.diagnostic.Bytes(n, upload)
		}
		if lim := c.currentLimiter(); lim != nil {
			paceCounted(c.ctx, lim, n, c.userID, func(error) {
				c.policyClose.Store(true)
				_ = c.Close()
			})
		}
	}
}

func (c *trackedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.upload, true)} // 从入站读取 = 用户上传
}

func (c *trackedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.download, false)} // 向入站写入 = 用户下载
}

func (c *trackedConn) Upstream() any           { return c.Conn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

// ─── trackedPacketConn (UDP / QUIC) ─────────────────────────────────────────

type trackedPacketConn struct {
	diagnostic *diagnostics.Session
	N.PacketConn
	tracker   *ConnTracker
	log3Obs   log3.Observation
	us        *userStats
	userID    int
	uuid      string // user UUID for per-operation limiter resolution (P0-01)
	connID    string
	sourceIP  string
	ctx       context.Context
	closeOnce sync.Once
	closeErr  error
	// policyClose uses the same set-before-close atomic race semantics as
	// trackedConn: policy revocation/pacing wins only for closes after Store.
	policyClose atomic.Bool
	// setupFailed mirrors trackedConn: set by HandshakeFailure, cleared
	// by HandshakeSuccess, consumed by Close as the connect-error signal.
	setupFailed atomic.Bool
}

// HandshakeFailure implements N.HandshakeFailure: the packet connection
// manager calls it when outbound packet setup (dial / listen) fails,
// immediately before closing the connection. Forwarded to the wrapped
// packet connection when it implements the callback, preserving its
// semantics and return value (LOG-1-R1 M-03).
func (c *trackedPacketConn) HandshakeFailure(err error) error {
	c.setupFailed.Store(true)
	if c.tracker != nil && c.tracker.destlog != nil {
		c.tracker.destlog.DialFailure(c.log3Obs)
	}
	if inner, ok := c.PacketConn.(N.HandshakeFailure); ok {
		return inner.HandshakeFailure(err)
	}
	return nil
}

// HandshakeSuccess implements N.HandshakeSuccess: called once the
// outbound packet connection is established. Forwarded to the wrapped
// packet connection when it implements the callback (M-03).
func (c *trackedPacketConn) HandshakeSuccess() error {
	c.setupFailed.Store(false)
	if c.tracker != nil && c.tracker.destlog != nil {
		c.tracker.destlog.Established(c.log3Obs)
	}
	if inner, ok := c.PacketConn.(N.HandshakeSuccess); ok {
		return inner.HandshakeSuccess()
	}
	return nil
}

// currentLimiter resolves the limiter in force for this connection's
// user right now (see ConnTracker.limiterFor, G1-R1 P0-01).
func (c *trackedPacketConn) currentLimiter() *rate.Limiter {
	if c.tracker == nil {
		return nil
	}
	return c.tracker.limiterFor(c.uuid)
}

func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		n := int64(buffer.Len())
		c.diagnostic.Bytes(n, true)
		if c.tracker != nil && c.tracker.destlog != nil {
			c.tracker.destlog.AddBytes(c.log3Obs, n, 0)
		}
		if c.us != nil {
			c.us.upload.Add(n) // 从入站读取 = 用户上传
		}
		if lim := c.currentLimiter(); lim != nil {
			if werr := waitForTokens(c.ctx, lim, int(n)); werr != nil {
				return dest, werr
			}
		}
	}
	return dest, err
}

func (t *ConnTracker) recordSniffedDNSQuery(uid int, metadata adapter.InboundContext, conn N.PacketConn) N.PacketConn {
	if t.destlog == nil || !strings.EqualFold(metadataProtocol(metadata), "dns") {
		return conn
	}
	cached, ok := conn.(*singBufio.CachedPacketConn)
	if !ok {
		return conn
	}
	packet := cached.ReadCachedPacket()
	if packet == nil {
		return conn
	}
	if packet.Buffer != nil {
		if domain := dnsQuestionName(packet.Buffer.Bytes()); domain != "" {
			t.destlog.Record(log3.Observation{
				Window:          time.Now(),
				UserID:          uid,
				DestDomain:      domain,
				DestPort:        int(metadata.Destination.Port),
				FactSource:      "dns_query",
				Sessions:        1,
				EvidenceQuality: 1,
			})
		}
	}
	conn = singBufio.NewCachedPacketConn(conn, packet.Buffer, packet.Destination)
	N.PutPacketBuffer(packet)
	return conn
}

func dnsQuestionName(packet []byte) string {
	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil || header.Response {
		return ""
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) == 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(questions[0].Name.String(), "."))
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, dest singM.Socksaddr) error {
	n := int64(buffer.Len())

	// Apply rate limiting before write, resolved at call time.
	if lim := c.currentLimiter(); lim != nil {
		if err := waitForTokens(c.ctx, lim, int(n)); err != nil {
			return err
		}
	}

	err := c.PacketConn.WritePacket(buffer, dest)
	if err == nil {
		c.diagnostic.Bytes(n, false)
		if c.tracker != nil && c.tracker.destlog != nil {
			c.tracker.destlog.AddBytes(c.log3Obs, 0, n)
		}
		if c.us != nil {
			c.us.download.Add(n) // 向入站写入 = 用户下载
		}
	}
	return err
}

func (c *trackedPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.diagnostic != nil {
			reason := diagnostics.ReasonEstablished
			if c.policyClose.Load() {
				reason = diagnostics.ReasonPolicy
			} else if c.setupFailed.Load() {
				reason = diagnostics.ReasonDialFail
			}
			c.diagnostic.CloseWithReasonAndSetupFailed(c.setupFailed.Load(), reason)
		}
		c.closeErr = c.PacketConn.Close()
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
		}
		c.tracker.removeConnRef(c.connID)
	})
	return c.closeErr
}

func (c *trackedPacketConn) makeCountFunc(counter *atomic.Int64, upload bool) N.CountFunc {
	// Same contract as trackedConn.makeCountFunc: count in full,
	// resolve the limiter per invocation (P0-01), pace with chunked
	// waiting (P0-04), close the connection on a non-cancellation
	// pacing failure (G1-R3 P0-04-R2).
	return func(n int64) {
		counter.Add(n)
		// FIX-N5: record destlog bytes exactly once, mirroring the TCP
		// zero-copy path and the non-zero-copy ReadPacket/WritePacket
		// paths; this callback previously never recorded them, so UDP
		// zero-copy traffic was missing from the destination log.
		if c.tracker != nil && c.tracker.destlog != nil {
			if upload {
				c.tracker.destlog.AddBytes(c.log3Obs, n, 0)
			} else {
				c.tracker.destlog.AddBytes(c.log3Obs, 0, n)
			}
		}
		if c.diagnostic != nil {
			c.diagnostic.Bytes(n, upload)
		}
		if lim := c.currentLimiter(); lim != nil {
			paceCounted(c.ctx, lim, n, c.userID, func(error) {
				c.policyClose.Store(true)
				_ = c.Close()
			})
		}
	}
}

func (c *trackedPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.upload, true)} // from inbound = user upload (FIX-N5, F-N-12-10/19: was bound to download)
}

func (c *trackedPacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.download, false)} // to inbound = user download (FIX-N5, F-N-12-11/19: was bound to upload)
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return true }
func (c *trackedPacketConn) WriterReplaceable() bool { return true }
