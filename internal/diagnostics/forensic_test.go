package diagnostics

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestHLLR1BFinalAcceptanceMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("HLL acceptance matrix (~7.6e8 adds) runs only in full test mode")
	}
	const (
		seed   int64 = 0x6c6f67322d696630
		trials       = 20000
	)
	t.Logf("A-05 seed=%d input=per-trial random odd-multiplier affine permutation over uint64; keys are distinct within each trial; each key goes through HyperLogLog.Add (SHA-256) and Estimate; no seed selection", seed)
	rng := rand.New(rand.NewSource(seed))
	for _, cardinality := range []int{0, 1, 10, 20, 50, 200, 500, 800, 1000, 1100, 1280, 1500, 1800, 2000, 2200, 2400, 2560, 2800, 3000, 5000, 10000} {
		signedRelativeErrors := make([]float64, trials)
		smallDistribution := make(map[uint64]int)
		successes := 0
		smallSignedErrors := 0.0
		for trial := 0; trial < trials; trial++ {
			offset, step := rng.Uint64(), rng.Uint64()|1
			h := &HyperLogLog{}
			for i := 0; i < cardinality; i++ {
				var key [8]byte
				binary.LittleEndian.PutUint64(key[:], offset+uint64(i)*step)
				h.Add(key[:])
			}
			got := h.Estimate()
			if cardinality < 200 {
				smallDistribution[got]++
				difference := int(got) - cardinality
				smallSignedErrors += float64(difference)
				if (cardinality <= 1 && difference == 0) ||
					(cardinality > 1 && absInt(difference) <= 2) {
					successes++
				}
				continue
			}
			signed := (float64(got) - float64(cardinality)) / float64(cardinality)
			signedRelativeErrors[trial] = signed
			if math.Abs(signed) <= 0.12 {
				successes++
			}
		}

		failures := trials - successes
		if cardinality < 200 {
			estimates := make([]uint64, 0, len(smallDistribution))
			for estimate := range smallDistribution {
				estimates = append(estimates, estimate)
			}
			sort.Slice(estimates, func(i, j int) bool { return estimates[i] < estimates[j] })
			var distribution strings.Builder
			for i, estimate := range estimates {
				if i != 0 {
					distribution.WriteByte(',')
				}
				fmt.Fprintf(&distribution, "%d:%d", estimate, smallDistribution[estimate])
			}
			meanSignedError := smallSignedErrors / trials
			lower, upper := wilson95(successes, trials)
			t.Logf("A-05 p=10 small_cardinality=%d trials=%d successes=%d failures=%d pass_rate=%.4f mean_signed_error=%.6f pass_rate_95_CI_reporting_only={%.6f,%.6f} estimate_distribution={%s}",
				cardinality, trials, successes, failures, float64(successes)/trials,
				meanSignedError, lower, upper, distribution.String())
			minimumPasses := 19000
			if cardinality <= 1 {
				minimumPasses = trials
			}
			if successes < minimumPasses {
				t.Errorf("A-05 p=10 small_cardinality=%d: %d/%d pass, need at least %d",
					cardinality, successes, trials, minimumPasses)
			}
			if cardinality > 1 && math.Abs(meanSignedError) > 0.5 {
				t.Errorf("A-05 p=10 small_cardinality=%d: mean signed error %.6f exceeds +/-0.5",
					cardinality, meanSignedError)
			}
			continue
		}

		sort.Float64s(signedRelativeErrors)
		sum := 0.0
		for _, err := range signedRelativeErrors {
			sum += err
		}
		mean := sum / trials
		lower, upper := wilson95(successes, trials)
		t.Logf("A-05 p=10 cardinality=%d trials=%d successes=%d failures=%d pass_rate=%.4f mean_signed_relative_error=%.6f error_quantiles_signed_relative={p05:%.6f,p50:%.6f,p95:%.6f} pass_rate_95_CI_reporting_only={%.6f,%.6f}",
			cardinality, trials, successes, failures, float64(successes)/trials, mean,
			signedRelativeErrors[trials*5/100], signedRelativeErrors[trials/2], signedRelativeErrors[trials*95/100], lower, upper)
		if successes < 19800 {
			t.Errorf("A-05 p=10 cardinality=%d: %d/%d trials within 12%%; need at least 19800", cardinality, successes, trials)
		}
	}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func wilson95(successes, trials int) (float64, float64) {
	const z = 1.959963984540054
	p := float64(successes) / float64(trials)
	denominator := 1 + z*z/float64(trials)
	center := (p + z*z/(2*float64(trials))) / denominator
	margin := z * math.Sqrt((p*(1-p)+z*z/(4*float64(trials)))/float64(trials)) / denominator
	return center - margin, center + margin
}

func TestSpaceSavingTopK(t *testing.T) {
	s := NewSpaceSaving()
	for i := 0; i < 1000; i++ {
		key := uint64(1)
		if i%10 == 0 {
			key = 2
		}
		s.Add(key)
	}
	top := s.Top(5)
	if len(top) == 0 || top[0].key != 1 && top[0].key != 2 {
		t.Fatalf("unexpected top: %+v", top)
	}
	found1, found2 := false, false
	for _, v := range top {
		found1 = found1 || v.key == 1
		found2 = found2 || v.key == 2
	}
	if !found1 || !found2 {
		t.Fatalf("expected known keys 1 and 2 in top-5: %+v", top)
	}
}

func TestSpaceSavingConcentrationScenarios(t *testing.T) {
	scenarios := []struct {
		name   string
		counts map[uint64]int
	}{
		{name: "uniform", counts: map[uint64]int{1: 100, 2: 100, 3: 100, 4: 100}},
		{name: "single hot spot", counts: map[uint64]int{1: 1000, 2: 100, 3: 100, 4: 100}},
		{name: "multi hot spot", counts: map[uint64]int{1: 600, 2: 400, 3: 200, 4: 200, 5: 100}},
	}
	for _, scenario := range scenarios {
		t.Run(scenario.name, func(t *testing.T) {
			sketch := NewSpaceSaving()
			for key, count := range scenario.counts {
				for i := 0; i < count; i++ {
					sketch.Add(key)
				}
			}
			if len(sketch.counters) != len(scenario.counts) {
				t.Fatalf("counter count=%d, want %d", len(sketch.counters), len(scenario.counts))
			}
			for _, counter := range sketch.counters {
				if counter.estimate != 0 {
					t.Fatalf("no-replacement estimate=%d", counter.estimate)
				}
			}
		})
	}
	t.Run("more than 64 distinct targets with replacement", func(t *testing.T) {
		sketch := NewSpaceSaving()
		exact := make([]uint64, SpaceSavingCapacity+36)
		for i := range exact {
			exact[i] = uint64(i + 1)
		}
		for repeat := 0; repeat < 20; repeat++ {
			for _, key := range exact {
				sketch.Add(key)
			}
		}
		if len(sketch.counters) != SpaceSavingCapacity {
			t.Fatalf("stored=%d, want %d", len(sketch.counters), SpaceSavingCapacity)
		}
		for _, counter := range sketch.counters {
			if counter.count == 0 || counter.count+counter.estimate == 0 {
				t.Fatalf("invalid counter: %+v", counter)
			}
		}
	})
}

func TestSpaceSavingProductionShareReconciliation(t *testing.T) {
	t.Run("no replacement exact top shares", func(t *testing.T) {
		exact := map[uint64]uint64{1: 500, 2: 300, 3: 150, 4: 50}
		u := &forensicUserWindow{top: NewSpaceSaving()}
		total := uint64(0)
		for key, count := range exact {
			for i := uint64(0); i < count; i++ {
				u.top.Add(key)
			}
			total += count
		}
		u.observed = total
		top1, top5, ok := estimatedShares(u)
		if !ok {
			t.Fatal("estimated shares unavailable")
		}
		if math.Abs(top1-float64(500)/float64(total)) > 1e-12 || math.Abs(top5-1) > 1e-12 {
			t.Fatalf("no-replacement shares top1=%f top5=%f", top1, top5)
		}
	})
	t.Run("replacement classic error bound", func(t *testing.T) {
		for _, reverse := range []bool{false, true} {
			u := &forensicUserWindow{top: NewSpaceSaving()}
			total := uint64(0)
			exact := make(map[uint64]uint64)
			for key := uint64(1); key <= 100; key++ {
				exact[key] = 1
			}
			exact[1], exact[2], exact[3], exact[4], exact[5] = 1200, 900, 700, 500, 300
			for _, count := range exact {
				total += count
			}
			keys := make([]uint64, 0, len(exact))
			for key := range exact {
				keys = append(keys, key)
			}
			sort.Slice(keys, func(i, j int) bool {
				if reverse {
					return keys[i] > keys[j]
				}
				return keys[i] < keys[j]
			})
			for _, key := range keys {
				for i := uint64(0); i < exact[key]; i++ {
					u.top.Add(key)
				}
			}
			u.observed = total
			top1, top5, ok := estimatedShares(u)
			if !ok {
				t.Fatal("estimated shares unavailable")
			}
			trueTop1 := float64(exact[1]) / float64(total)
			trueTop5 := float64(exact[1]+exact[2]+exact[3]+exact[4]+exact[5]) / float64(total)
			bound := float64(total/uint64(SpaceSavingCapacity)) / float64(total)
			if math.Abs(top1-trueTop1) > bound+1e-12 || math.Abs(top5-trueTop5) > bound+1e-12 {
				t.Errorf("shares top1=%f/%f top5=%f/%f bound=%f", top1, trueTop1, top5, trueTop5, bound)
			}
			top := u.top.Top(5)
			found := make(map[uint64]bool)
			for _, v := range top {
				found[v.key] = true
			}
			for key := uint64(1); key <= 5; key++ {
				if !found[key] {
					t.Errorf("true top-5 key %d was not retained", key)
				}
			}
		}
	})
}

func TestPortCategoryBoundaries(t *testing.T) {
	tests := []struct {
		port uint16
		udp  bool
		want string
	}{
		{53, false, "dns"}, {80, false, "web"}, {443, true, "web"},
		{25, false, "mail"}, {1023, false, "other_low"},
		{1024, false, "high"}, {9999, true, "udp_other"},
	}
	for _, tt := range tests {
		if got := ClassifyPortCategory(tt.port, tt.udp); got != tt.want {
			t.Fatalf("port=%d udp=%v got=%s want=%s", tt.port, tt.udp, got, tt.want)
		}
	}
}

func TestForensicTaxonomyAndSaltRotation(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	firstSalt := c.forensicSalt
	s1 := c.open(testBase.Add(10*time.Second), 1001, src, dst, false, 80)
	s1.closeReason(testBase.Add(11*time.Second), ReasonDialFail)
	s2 := c.open(testBase.Add(12*time.Second), 1001, src, dst, false, 443)
	s2.closeReason(testBase.Add(13*time.Second), ReasonPolicy)
	s3 := c.open(testBase.Add(14*time.Second), 1001, src, dst, false, 53)
	s3.closeReason(testBase.Add(15*time.Second), ReasonEstablished)
	c.advance(testBase.Add(windowSize))
	if got := c.forensicSalt; got == firstSalt {
		t.Fatal("window salt was not rotated")
	}
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("no forensic report")
	}
	if fr.Type != "diag.forensic.v1" || len(fr.Rows) != 1 {
		t.Fatalf("forensic envelope=%+v", fr)
	}
	row := fr.Rows[0]
	if row.TaxonomyDialFail != 1 || row.TaxonomyPolicyClose != 1 || row.TaxonomyEstablishedClose != 1 {
		t.Fatalf("taxonomy mismatch: %+v", row)
	}
	if row.PortWeb != 2 || row.PortDNS != 1 {
		t.Fatalf("category histogram mismatch: web=%d dns=%d", row.PortWeb, row.PortDNS)
	}
}

func TestForensicHLLInputsAreSaltedAndStable(t *testing.T) {
	c, _ := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst4 := netip.MustParseAddr("198.51.100.9")
	dst6 := netip.MustParseAddr("2001:db8:1::1234")
	sessions := []*Session{
		c.open(testBase.Add(time.Second), 1001, src, dst4, false, 443),
		c.open(testBase.Add(2*time.Second), 1001, src, dst4, false, 443),
		c.open(testBase.Add(3*time.Second), 1001, src, dst6, false, 443),
	}
	for _, session := range sessions {
		if session == nil {
			t.Fatal("sessions not opened")
		}
	}
	window, _ := c.forensicUsers.Get(1001)
	wantSketch := func(raw []byte) HyperLogLog {
		var salted [8]byte
		binary.LittleEndian.PutUint64(salted[:], c.saltKey(raw))
		var want HyperLogLog
		want.Add(salted[:])
		return want
	}
	a4 := dst4.As4()
	p4 := netip.PrefixFrom(dst4, 24).Masked().Addr().As4()
	a6 := dst6.As16()
	p6 := netip.PrefixFrom(dst6, 64).Masked().Addr().As16()
	for _, check := range []struct {
		name string
		got  HyperLogLog
		want HyperLogLog
	}{
		{name: "IPv4", got: window.ip4, want: wantSketch(a4[:])},
		{name: "IPv4 prefix", got: window.prefix4, want: wantSketch(p4[:])},
		{name: "IPv6", got: window.ip6, want: wantSketch(a6[:])},
		{name: "IPv6 prefix", got: window.prefix6, want: wantSketch(p6[:])},
	} {
		if check.got != check.want {
			t.Errorf("%s HLL did not receive the deterministic salted key", check.name)
		}
	}
	if got := window.ip4.Estimate(); got != 1 {
		t.Fatalf("repeated IPv4 target estimate=%d, want 1", got)
	}
}

func TestOpenDomainForensicIdentity(t *testing.T) {
	c, ch := testCollector(t)
	now := time.Now().UTC().Truncate(windowSize)
	c.mu.Lock()
	c.start, c.since, c.last = now, now, now
	c.mu.Unlock()
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	session := c.OpenDomain(1001, src, dst, false, 443, "example.test")
	if session == nil {
		t.Fatal("domain session not opened")
	}
	state, _ := c.forensicSessions.Get(session)
	if state == nil {
		t.Fatal("domain session metadata was not budgeted")
	}
	if got, want := state.targetKey, c.DomainKey("example.test"); got != want {
		t.Fatalf("domain target key=%d, want %d", got, want)
	}
	if len(state.domainIdentity) != 8 || !state.targetKeyValid {
		t.Fatalf("domain identity state malformed: %+v", state)
	}
	session.CloseWithReason(ReasonPolicy)
	if _, live := c.forensicSessions.Get(session); session.target.IsValid() || session.targetValid || live {
		t.Fatalf("sensitive session fields survived Close: %+v", session)
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatalf("domain forensic report missing or malformed: %+v", fr)
	}
	row := fr.Rows[0]
	if row.DestIPEstV4 == nil || *row.DestIPEstV4 != 1 || row.DestIPEstV6 != nil {
		t.Fatalf("domain identity estimates mismatch: v4=%v v6=%v", row.DestIPEstV4, row.DestIPEstV6)
	}
	if row.DestPrefixEstV4 == nil || *row.DestPrefixEstV4 != 1 {
		t.Fatalf("resolved domain IP must enter prefix sketches: %+v", row)
	}
	if row.DestPortEst == nil || *row.DestPortEst != 1 || row.PortWeb != 1 ||
		row.TaxonomyPolicyClose != 1 {
		t.Fatalf("domain session port/taxonomy mismatch: %+v", row)
	}
}

func TestForensicCarryoverRekeysIPPortAndOmitsDomainIdentity(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	carriedIP := c.open(testBase.Add(time.Second), 1001, src, dst, false, 443)
	carriedDomain := c.openDomain(testBase.Add(2*time.Second), 1001, src, dst, false, 443, "same.example")
	if carriedIP == nil || carriedDomain == nil {
		t.Fatal("failed to open carry-over sessions")
	}
	oldSalt := c.forensicSalt
	c.advance(testBase.Add(windowSize))
	if _, ok := ch.forensicQueue.popForensic(); !ok {
		t.Fatal("first-window forensic report missing")
	}
	if c.forensicSalt == oldSalt {
		t.Fatal("salt did not rotate at reset")
	}
	ipState, _ := c.forensicSessions.Get(carriedIP)
	domainState, _ := c.forensicSessions.Get(carriedDomain)
	if ipState == nil || domainState == nil {
		t.Fatal("carried session metadata missing")
	}
	if want := c.DestKey(dst); ipState.targetKey != want {
		t.Fatalf("carried IP key=%d, want new-window key %d", ipState.targetKey, want)
	}
	if want := c.saltKey(binary.LittleEndian.AppendUint16(nil, 443)); ipState.portSeed != want {
		t.Fatal("carried IP port identity was not re-keyed")
	}
	if domainState.targetKeyValid || domainState.domainIdentity != [8]byte{} {
		t.Fatal("carried domain identity was not made unattributed")
	}

	newIP := c.open(testBase.Add(windowSize+time.Second), 1001, src, dst, false, 443)
	newDomain := c.openDomain(testBase.Add(windowSize+2*time.Second), 1001, src, dst, false, 443, "same.example")
	if newIP == nil || newDomain == nil {
		t.Fatal("failed to open new-window sessions")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatalf("second-window forensic report missing or malformed: %+v", fr)
	}
	if fr.CarriedDomainUnattributedSessions != 1 {
		t.Fatalf("carried domain header count=%d, want 1", fr.CarriedDomainUnattributedSessions)
	}
	row := fr.Rows[0]
	if row.DestIPEstV4 == nil || *row.DestIPEstV4 != 1 ||
		row.DestPrefixEstV4 == nil || *row.DestPrefixEstV4 != 1 {
		t.Fatalf("same IP across carry-over/new/domain sessions counted more than once: %+v", row)
	}
	if row.DestPortEst == nil || *row.DestPortEst != 1 ||
		row.PortWeb != 4 {
		t.Fatalf("port carry-over histogram/estimate mismatch: %+v", row)
	}
	if row.DestTop1Share == nil || math.Abs(*row.DestTop1Share-0.5) > 1e-12 ||
		row.DestTop5Share == nil || math.Abs(*row.DestTop5Share-0.75) > 1e-12 {
		t.Fatalf("re-keyed top1/top5 shares=%v/%v, want 0.5/0.75",
			row.DestTop1Share, row.DestTop5Share)
	}
}

func TestUnresolvedCarriedDomainIsAbsentFromDestinationSketches(t *testing.T) {
	c, ch := testCollector(t)
	session := c.openDomain(testBase.Add(time.Second), 1001, netip.MustParseAddr("192.0.2.1"),
		netip.Addr{}, false, 53, "unresolved.example")
	if session == nil {
		t.Fatal("failed to open unresolved domain session")
	}
	c.advance(testBase.Add(windowSize))
	if _, ok := ch.forensicQueue.popForensic(); !ok {
		t.Fatal("first-window forensic report missing")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatalf("carry-over forensic report missing or malformed: %+v", fr)
	}
	if fr.CarriedDomainUnattributedSessions != 1 {
		t.Fatalf("carried domain header count=%d, want 1", fr.CarriedDomainUnattributedSessions)
	}
	row := fr.Rows[0]
	if row.DestIPEstV4 != nil || row.DestIPEstV6 != nil ||
		row.DestPrefixEstV4 != nil || row.DestPrefixEstV6 != nil ||
		row.DestTop1Share != nil || row.DestTop5Share != nil {
		t.Fatalf("unresolved carried domain appeared in destination sketches: %+v", row)
	}
	if row.DestPortEst == nil || *row.DestPortEst != 1 ||
		row.PortDNS != 1 {
		t.Fatalf("carried domain port facts were lost: %+v", row)
	}
}

func TestDomainIPSketchesUseOnlyKnownRealAddresses(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	t.Run("two domains resolve to one IP", func(t *testing.T) {
		c, ch := testCollector(t)
		c.openDomain(testBase.Add(time.Second), 1001, src, dst, false, 443, "one.example")
		c.openDomain(testBase.Add(2*time.Second), 1001, src, dst, false, 443, "two.example")
		c.sealForensic()
		fr, ok := ch.forensicQueue.popForensic()
		if !ok || len(fr.Rows) != 1 {
			t.Fatalf("forensic report missing: %+v", fr)
		}
		row := fr.Rows[0]
		if row.DestIPEstV4 == nil || *row.DestIPEstV4 != 1 ||
			row.DestPrefixEstV4 == nil || *row.DestPrefixEstV4 != 1 {
			t.Fatalf("resolved domain IPs were not deduplicated: %+v", row)
		}
	})
	t.Run("direct IP and domain resolve to same IP", func(t *testing.T) {
		c, ch := testCollector(t)
		c.open(testBase.Add(time.Second), 1001, src, dst, false, 443)
		c.openDomain(testBase.Add(2*time.Second), 1001, src, dst, false, 443, "same.example")
		c.sealForensic()
		fr, ok := ch.forensicQueue.popForensic()
		if !ok || len(fr.Rows) != 1 {
			t.Fatalf("forensic report missing: %+v", fr)
		}
		if got := fr.Rows[0].DestIPEstV4; got == nil || *got != 1 {
			t.Fatalf("direct and resolved-domain IPs did not deduplicate: %v", got)
		}
	})
	t.Run("unresolved domain is absent from IP sketches but in concentration", func(t *testing.T) {
		c, ch := testCollector(t)
		c.openDomain(testBase.Add(time.Second), 1001, src, netip.Addr{}, false, 443, "unknown.example")
		c.sealForensic()
		fr, ok := ch.forensicQueue.popForensic()
		if !ok || len(fr.Rows) != 1 {
			t.Fatalf("forensic report missing: %+v", fr)
		}
		row := fr.Rows[0]
		if row.DestIPEstV4 != nil || row.DestIPEstV6 != nil ||
			row.DestPrefixEstV4 != nil || row.DestPrefixEstV6 != nil {
			t.Fatalf("unresolved domain entered IP sketches: %+v", row)
		}
		if row.DestTop1Share == nil || *row.DestTop1Share != 1 ||
			row.DestTop5Share == nil || *row.DestTop5Share != 1 {
			t.Fatalf("unresolved domain missing from concentration: %+v", row)
		}
	})
}

func TestForensicEvictionPriority(t *testing.T) {
	ch := &Channel{queue: newReportQueue(), forensicQueue: newReportQueue()}
	t.Cleanup(func() { ch.queue.drain(); ch.forensicQueue.drain() })
	ch.queue.maxReports = 1
	ch.enqueueForensic(ForensicReport{NodeID: 1, Rows: []ForensicRow{{UserID: 1}}})
	ch.enqueue(Report{NodeID: 1})
	if got := ch.forensicDrops.Load(); got != 1 {
		t.Fatalf("forensic drops=%d want=1", got)
	}
	if got := ch.drops.Load(); got != 0 {
		t.Fatalf("M1 drops=%d want=0", got)
	}
	if _, ok := ch.forensicQueue.popForensic(); ok {
		t.Fatal("forensic report should be evicted first")
	}
	if _, ok := ch.queue.pop(); !ok {
		t.Fatal("M1 report must survive forensic-first eviction")
	}
}

func TestClockStateThresholdsAndAbsent(t *testing.T) {
	ch := &Channel{}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := now.Add(windowSize)
	if _, _, ok := ch.clockState(now, end); ok {
		t.Fatal("empty clock samples must be absent")
	}
	ch.sampleClock(now.Add(1500*time.Millisecond), 0, now)
	ch.sampleClock(now.Add(1500*time.Millisecond), 0, now)
	if _, state, ok := ch.clockState(now, end); !ok || state != "uncertain" {
		t.Fatalf("2 samples state=%q ok=%v want uncertain", state, ok)
	}
	for i := 0; i < 3; i++ {
		ch.sampleClock(now.Add(2500*time.Millisecond), 0, now)
	}
	if _, state, ok := ch.clockState(now, end); !ok || state != "uncertain" {
		t.Fatalf("threshold state=%q ok=%v want uncertain", state, ok)
	}
	for i := 0; i < 5; i++ {
		ch.sampleClock(now.Add(-6000*time.Millisecond), 0, now)
	}
	if _, state, ok := ch.clockState(now, end); !ok || state != "degraded" {
		t.Fatalf("degraded state=%q ok=%v", state, ok)
	}
}

func TestForensicClockSamplesAreWindowFresh(t *testing.T) {
	type sample struct {
		offset   int64
		previous bool
		future   bool
		atStart  bool
		atEnd    bool
	}
	tests := []struct {
		name       string
		samples    []sample
		wantOffset *int64
		wantState  *string
	}{
		{name: "previous window only", samples: []sample{{offset: 9000, previous: true}}},
		{name: "future window only", samples: []sample{{offset: 9000, future: true}}},
		{name: "sample at window start", samples: []sample{{atStart: true}},
			wantOffset: int64Ptr(0), wantState: stringPtr("uncertain")},
		{name: "sample at window end", samples: []sample{{atEnd: true}}},
		{name: "one current sample", samples: []sample{{offset: 100}},
			wantOffset: int64Ptr(100), wantState: stringPtr("uncertain")},
		{name: "current median excludes previous", samples: []sample{
			{offset: -10000, previous: true}, {offset: 100}, {offset: 200}, {offset: 300},
		},
			wantOffset: int64Ptr(200), wantState: stringPtr("synced")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, ch := testCollector(t)
			for _, sample := range tt.samples {
				at := testBase.Add(time.Second)
				if sample.atStart {
					at = testBase
				} else if sample.atEnd {
					at = testBase.Add(windowSize)
				} else if sample.previous {
					at = testBase.Add(-time.Second)
				} else if sample.future {
					at = testBase.Add(windowSize + time.Second)
				}
				ch.sampleClock(at.Add(time.Duration(sample.offset)*time.Millisecond), 0, at)
			}
			c.ensureForensicUser(1001)
			c.sealForensic()
			fr, ok := ch.forensicQueue.popForensic()
			if !ok {
				t.Fatal("forensic report missing")
			}
			if tt.wantOffset == nil {
				if fr.ClockOffsetMS != nil || fr.ClockSyncState != nil {
					t.Fatalf("stale clock fields present: offset=%v state=%v", fr.ClockOffsetMS, fr.ClockSyncState)
				}
				return
			}
			if fr.ClockOffsetMS == nil || *fr.ClockOffsetMS != *tt.wantOffset ||
				fr.ClockSyncState == nil || *fr.ClockSyncState != *tt.wantState {
				var gotOffset int64
				var gotState string
				if fr.ClockOffsetMS != nil {
					gotOffset = *fr.ClockOffsetMS
				}
				if fr.ClockSyncState != nil {
					gotState = *fr.ClockSyncState
				}
				t.Fatalf("clock fields=%d/%s, want %d/%s", gotOffset, gotState, *tt.wantOffset, *tt.wantState)
			}
		})
	}
}

func TestForensicClockDelayedSealAndMultiWindowCatchup(t *testing.T) {
	t.Run("delayed seal excludes next-window sample", func(t *testing.T) {
		c, ch := testCollector(t)
		c.open(testBase.Add(time.Second), 1001, netip.MustParseAddr("192.0.2.1"),
			netip.MustParseAddr("198.51.100.1"), false, 443)
		received := testBase.Add(windowSize + time.Second)
		ch.sampleClock(received, 0, received)
		c.advance(testBase.Add(windowSize))
		first, ok := ch.forensicQueue.popForensic()
		if !ok || first.ClockOffsetMS != nil || first.ClockSyncState != nil {
			t.Fatalf("delayed first window used future sample: %+v", first)
		}
		c.sealForensic()
		second, ok := ch.forensicQueue.popForensic()
		if !ok || second.ClockOffsetMS == nil || second.ClockSyncState == nil {
			t.Fatalf("sample was not attributed to its own window: %+v", second)
		}
	})

	t.Run("catch-up assigns a sample only to its window", func(t *testing.T) {
		c, ch := testCollector(t)
		c.open(testBase.Add(time.Second), 1001, netip.MustParseAddr("192.0.2.1"),
			netip.MustParseAddr("198.51.100.1"), false, 443)
		received := testBase.Add(2*windowSize + time.Second)
		ch.sampleClock(received, 0, received)
		c.advance(testBase.Add(3 * windowSize))
		for i := 0; i < 3; i++ {
			fr, ok := ch.forensicQueue.popForensic()
			if !ok {
				t.Fatalf("window %d forensic report missing", i)
			}
			hasClock := fr.ClockOffsetMS != nil && fr.ClockSyncState != nil
			if hasClock != (i == 2) {
				t.Fatalf("window %d clock sample presence=%v, want %v", i, hasClock, i == 2)
			}
		}
	})
}

func TestClockSamplesRequireAcceptedAckAndBoundRTT(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		delay      time.Duration
		wantAccept bool
		wantSample bool
	}{
		{name: "valid queued ack", status: http.StatusAccepted,
			body: `{"ack":true,"code":"QUEUED"}`, wantAccept: true, wantSample: true},
		{name: "success without valid ack", status: http.StatusAccepted,
			body: `{"ack":false,"code":"QUEUED"}`},
		{name: "proxy error with plausible ack", status: http.StatusBadGateway,
			body: `{"ack":true,"code":"QUEUED"}`},
		{name: "service unavailable", status: http.StatusServiceUnavailable,
			body: `{"ack":true,"code":"QUEUED"}`},
		{name: "high round trip", status: http.StatusAccepted,
			body: `{"ack":true,"code":"QUEUED"}`, delay: maxClockSampleRTT + 50*time.Millisecond, wantAccept: true},
	}
	for _, tt := range tests {
		for _, route := range []string{"m1", "forensic"} {
			t.Run(tt.name+"/"+route, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Date", time.Now().UTC().Truncate(time.Second).Format(http.TimeFormat))
					if tt.delay != 0 {
						time.Sleep(tt.delay)
					}
					w.WriteHeader(tt.status)
					_, _ = w.Write([]byte(tt.body))
				}))
				defer server.Close()
				ch := &Channel{endpoint: server.URL, client: server.Client()}
				var retry, accepted bool
				if route == "forensic" {
					retry, accepted = ch.sendForensic(context.Background(), ForensicReport{Type: "diag.forensic.v1"})
				} else {
					retry, accepted = ch.send(context.Background(), Report{})
				}
				if accepted != tt.wantAccept {
					t.Fatalf("accepted=%v, want %v (retry=%v)", accepted, tt.wantAccept, retry)
				}
				ch.clockMu.Lock()
				samples := len(ch.clockSamples)
				ch.clockMu.Unlock()
				if (samples != 0) != tt.wantSample {
					t.Fatalf("clock samples=%d, want sample=%v", samples, tt.wantSample)
				}
			})
		}
	}
}

func int64Ptr(v int64) *int64 { return &v }

func stringPtr(v string) *string { return &v }

func TestMonotonicDegradedUserRegistry(t *testing.T) {
	c, ch := testCollector(t)
	c.recordForensicOverflow(77)
	c.recordForensicOverflow(77)
	c.ensureCountsOnlyUser(77)
	if got := c.sketchOverflowUsers; got != 1 {
		t.Fatalf("distinct degraded users=%d, want 1", got)
	}
	if counts, _ := c.forensicCounts.Get(77); counts == nil {
		t.Fatal("degraded user missing counts-only row")
	}

	c.ensureForensicUser(77)
	c.ensureForensicUser(77)
	if _, full := c.forensicUsers.Get(77); full {
		t.Fatal("degraded user was re-promoted to a full sketch")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("degraded forensic report missing")
	}
	if fr.SketchOverflowUsers != 1 || fr.SketchOverflowSaturated {
		t.Fatalf("degraded header=%+v", fr)
	}
}

func TestF3T2MigrationFailureHistoricalCountsPreservedAndF3T3NoFabricatedCounts(t *testing.T) {
	t.Run("counts unavailable then storage recovered", func(t *testing.T) {
		c, ch := testCollector(t)

		if !c.reserveForensicCountsMapBase() || !c.reserveForensicOverflowMapBase() {
			t.Fatal("failed to reserve shared forensic counts map base")
		}
		c.forensicOverflowUsers = newIntOpenTable[struct{}](MaxForensicOverflowUsers)
		agentForensicBudget.commitHandle(c.forensicOverflowMapBaseHandle)

		_, used := agentForensicBudget.snapshot()
		leave := forensicCountsBudget - used[forensicCountsClass] - 64
		handle, ok := agentForensicBudget.reserveHandle(forensicCountsClass, leave)
		if !ok {
			t.Fatal("failed to exhaust forensic counts budget for degraded-user gap")
		}
		heldBudget := true
		defer func() {
			if heldBudget {
				agentForensicBudget.abortHandle(handle)
			}
		}()

		c.markForensicDegraded(77)
		if counts, _ := c.forensicCounts.Get(77); counts != nil {
			t.Fatal("counts row unexpectedly allocated while counts budget was exhausted")
		}
		if got := c.sketchOverflowUsers; got != 1 {
			t.Fatalf("degraded registry count=%d, want 1", got)
		}

		agentForensicBudget.abortHandle(handle)
		heldBudget = false

		for i := 0; i < 3; i++ {
			_, counts := c.ensureForensicUser(77)
			if counts == nil {
				t.Fatalf("ensureForensicUser %d returned no counts-only row after recovery", i)
			}
			counts.observed++
		}
		if _, full := c.forensicUsers.Get(77); full {
			t.Fatal("degraded user received a full forensic sketch")
		}
		if got := c.sketchOverflowUsers; got != 1 {
			t.Fatalf("sketchOverflowUsers=%d, want exactly once", got)
		}
		got, _ := c.forensicCounts.Get(77)
		if got == nil || got.observed != 3 {
			t.Fatalf("counts-only row after recovery=%+v, want observed=3", got)
		}

		c.sealForensic()
		fr, ok := ch.forensicQueue.popForensic()
		if !ok {
			t.Fatal("counts-only forensic report missing")
		}
		if len(fr.Rows) != 1 {
			t.Fatalf("emitted forensic rows=%d, want 1", len(fr.Rows))
		}
		row := fr.Rows[0]
		if row.UserID != 77 {
			t.Fatalf("emitted row=%+v, want counts-only user 77", row)
		}
		if row.DestIPEstV4 != nil || row.DestPortEst != nil {
			t.Fatalf("degraded user emitted sketch fields: %+v", row)
		}
	})

	t.Run("live sketch migrates on degradation", func(t *testing.T) {
		c, ch := testCollector(t)
		u, counts := c.ensureForensicUser(88)
		if u == nil || counts != nil {
			t.Fatal("user 88 did not allocate a live sketch")
		}
		u.histogram.Web = 3
		u.histogram.DNS = 2
		u.dialFail = 4
		u.policyClose = 5
		u.establishedClose = 6
		u.observed = 7
		u.initial = 8

		c.markForensicDegraded(88)
		if _, full := c.forensicUsers.Get(88); full {
			t.Fatal("live sketch remained after migration to counts-only")
		}
		got, _ := c.forensicCounts.Get(88)
		if got == nil {
			t.Fatal("migration did not create counts-only row")
		}
		if got.histogram.Web != 3 || got.histogram.DNS != 2 ||
			got.dialFail != 4 || got.policyClose != 5 ||
			got.establishedClose != 6 || got.observed != 7 || got.initial != 8 {
			t.Fatalf("migrated counts=%+v, want live sketch totals", got)
		}
		if got := c.sketchOverflowUsers; got != 1 {
			t.Fatalf("sketchOverflowUsers=%d, want 1", got)
		}

		c.sealForensic()
		fr, ok := ch.forensicQueue.popForensic()
		if !ok {
			t.Fatal("migrated forensic report missing")
		}
		if len(fr.Rows) != 1 {
			t.Fatalf("emitted forensic rows=%d, want 1", len(fr.Rows))
		}
		row := fr.Rows[0]
		if row.UserID != 88 || row.PortWeb != 3 || row.PortDNS != 2 ||
			row.TaxonomyDialFail != 4 || row.TaxonomyPolicyClose != 5 ||
			row.TaxonomyEstablishedClose != 6 {
			t.Fatalf("migrated emitted row=%+v", row)
		}
	})
}

func TestDegradedUserRegistrySaturation(t *testing.T) {
	c, _ := testCollector(t)
	for i := 1; i <= MaxForensicOverflowUsers; i++ {
		c.markForensicDegraded(i)
	}
	c.markForensicDegraded(MaxForensicOverflowUsers + 1)
	if !c.forensicOverflowSaturated {
		t.Fatal("registry saturation did not set overflowSaturated")
	}
	if c.sketchOverflowUsers != MaxForensicOverflowUsers {
		t.Fatalf("sketchOverflowUsers=%d, want saturated count %d", c.sketchOverflowUsers, MaxForensicOverflowUsers)
	}
	c.sealForensic()
}

func TestF3T4RegistryCountsRecoveryOnlyAppliesNextWindow(t *testing.T) {
	c, ch := testCollector(t)

	// Fill the overflow identity registry to its hard limit.
	for i := 1; i <= MaxForensicOverflowUsers; i++ {
		c.markForensicDegraded(i)
	}
	if c.forensicOverflowUsers.Len() != MaxForensicOverflowUsers {
		t.Fatalf("overflow registry=%d, want %d", c.forensicOverflowUsers.Len(), MaxForensicOverflowUsers)
	}

	// Exhaust remaining counts-only budget so U cannot obtain identity or
	// counts storage even though the registry is already at its limit.
	_, used := agentForensicBudget.snapshot()
	leave := forensicCountsBudget - used[forensicCountsClass] - 64
	if leave <= 0 {
		t.Fatal("counts budget was already exhausted while preparing the combined gap")
	}
	handle, ok := agentForensicBudget.reserveHandle(forensicCountsClass, leave)
	if !ok {
		t.Fatal("failed to reserve counts budget gap")
	}
	heldBudget := true
	defer func() {
		if heldBudget {
			agentForensicBudget.abortHandle(handle)
		}
	}()

	const U = 9001
	c.markForensicDegraded(U)
	u, counts := c.ensureForensicUser(U)
	if u != nil || counts != nil {
		t.Fatalf("U received storage while registry and counts were unavailable: full=%v counts=%v", u != nil, counts != nil)
	}
	if !c.forensicUntrackedDegraded || !c.forensicOverflowSaturated {
		t.Fatalf("combined degradation flags untracked=%v saturated=%v", c.forensicUntrackedDegraded, c.forensicOverflowSaturated)
	}

	// Seal explicitly while counts storage is unavailable: saturation must be
	// present in the window header as a partial-observation signal.
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("saturated window forensic report missing")
	}
	if !fr.SketchOverflowSaturated {
		t.Fatalf("sealed header sketch_overflow_saturated=false: %+v", fr)
	}

	// Release the counts budget, then verify U and a newly arrived V cannot
	// acquire a full sketch while the window's irreversible flag remains set.
	agentForensicBudget.abortHandle(handle)
	heldBudget = false

	for _, id := range []int{U, 9002} {
		full, countsOnly := c.ensureForensicUser(id)
		if full != nil {
			t.Fatalf("user %d received full sketch after degradation recovery", id)
		}
		if _, exists := c.forensicUsers.Get(id); exists {
			t.Fatalf("user %d is present in forensicUsers after recovery", id)
		}
		countsStored, _ := c.forensicCounts.Get(id)
		if countsOnly == nil && countsStored == nil {
			t.Fatalf("user %d received neither counts-only nor explicit no-storage result", id)
		}
	}
	if !c.forensicUntrackedDegraded || !c.forensicOverflowSaturated {
		t.Fatalf("flags cleared before window reset: untracked=%v saturated=%v", c.forensicUntrackedDegraded, c.forensicOverflowSaturated)
	}

	// Real reset path for the next window: irreversible window state is cleared
	// and a fresh W identity can obtain a full sketch.
	c.advance(testBase.Add(windowSize))
	if c.forensicUntrackedDegraded || c.forensicOverflowSaturated {
		t.Fatalf("window reset did not clear degradation flags: untracked=%v saturated=%v", c.forensicUntrackedDegraded, c.forensicOverflowSaturated)
	}
	full, countsOnly := c.ensureForensicUser(9003)
	if full == nil || countsOnly != nil {
		t.Fatalf("post-reset W=%d counts=%v did not receive full sketch", 9003, countsOnly != nil)
	}
}

func TestSketchOverflowLimit(t *testing.T) {
	c, ch := testCollector(t)
	dst := netip.MustParseAddr("203.0.113.9")
	src := netip.MustParseAddr("192.0.2.1")
	for user := 1; user <= 1025; user++ {
		s := c.open(testBase.Add(time.Duration(user)*time.Millisecond), user, src, dst, false, 80)
		if s == nil {
			t.Fatalf("session %d not opened", user)
		}
		s.closeReason(testBase.Add(time.Duration(user+1)*time.Millisecond), ReasonEstablished)
	}
	c.channel.forensicDrops.Store(37)
	c.channel.forensicPersisted = 37
	c.advance(testBase.Add(windowSize))
	rows := 0
	overflow := uint64(0)
	var overflowRow *ForensicRow
	shardIndex, shardTotal := 0, 0
	var windowStats *ForensicReport
	for {
		fr, ok := ch.forensicQueue.popForensic()
		if !ok {
			break
		}
		if fr.ShardIndex != shardIndex+1 {
			t.Fatalf("shard_index=%d, want %d", fr.ShardIndex, shardIndex+1)
		}
		if shardIndex == 0 {
			shardTotal = fr.ShardTotal
			windowStats = fr
			if fr.Dropped != 37 {
				t.Fatalf("dropped_total=%d, want window snapshot 37", fr.Dropped)
			}
		} else if fr.ShardTotal != shardTotal {
			t.Fatalf("shard_total changed: got %d then %d", shardTotal, fr.ShardTotal)
		} else if fr.ObservedConnections != windowStats.ObservedConnections ||
			fr.Dropped != windowStats.Dropped ||
			fr.SketchOverflowUsers != windowStats.SketchOverflowUsers ||
			fr.CarriedDomainUnattributedSessions != windowStats.CarriedDomainUnattributedSessions {
			t.Fatalf("window header statistics differ across shards: first=%+v next=%+v", windowStats, fr)
		}
		shardIndex++
		rows += len(fr.Rows)
		overflow = fr.SketchOverflowUsers
		for i := range fr.Rows {
			if fr.Rows[i].UserID == 1025 {
				row := fr.Rows[i]
				overflowRow = &row
			}
		}
	}
	if shardTotal < 2 || shardIndex != shardTotal {
		t.Fatalf("received %d shards with declared total %d, want matching multiple shards", shardIndex, shardTotal)
	}
	if overflow != 1 {
		t.Fatalf("sketch overflow=%d want=1", overflow)
	}
	if rows != 1025 {
		t.Fatalf("forensic rows=%d want=1025", rows)
	}
	if overflowRow == nil {
		t.Fatal("overflow user row missing")
	}
	if overflowRow.TaxonomyEstablishedClose != 1 || overflowRow.PortWeb != 1 {
		t.Fatalf("counts-only user lost exact counters: %+v", *overflowRow)
	}
	if overflowRow.DestIPEstV4 != nil || overflowRow.DestIPEstV6 != nil ||
		overflowRow.DestPrefixEstV4 != nil || overflowRow.DestPrefixEstV6 != nil ||
		overflowRow.DestPortEst != nil || overflowRow.DestTop1Share != nil || overflowRow.DestTop5Share != nil {
		t.Fatalf("counts-only user has sketch output: %+v", *overflowRow)
	}
}

func TestForensicSealSnapshotsClockHeaderAcrossShards(t *testing.T) {
	c, ch := testCollector(t)
	dst := netip.MustParseAddr("203.0.113.9")
	src := netip.MustParseAddr("192.0.2.1")
	for user := 1; user <= 1025; user++ {
		s := c.open(testBase.Add(time.Duration(user)*time.Millisecond), user, src, dst, false, 80)
		if s == nil {
			t.Fatalf("session %d not opened", user)
		}
		s.closeReason(testBase.Add(time.Duration(user+1)*time.Millisecond), ReasonEstablished)
	}

	for i := 0; i < 3; i++ {
		received := testBase.Add(time.Duration(10+i) * time.Second)
		ch.sampleClock(received.Add(100*time.Millisecond), 0, received)
	}

	stopMutating := make(chan struct{})
	mutateDone := make(chan struct{})
	go func() {
		defer close(mutateDone)
		i := 0
		for {
			select {
			case <-stopMutating:
				return
			default:
				received := testBase.Add(time.Duration(10+i%20) * time.Second)
				offset := int64(100)
				if i%2 != 0 {
					offset = 9000
				}
				ch.sampleClock(received.Add(time.Duration(offset)*time.Millisecond), 0, received)
				i++
			}
		}
	}()

	c.sealForensic()
	close(stopMutating)
	<-mutateDone

	var firstOffset *int64
	var firstState *string
	shards := 0
	for {
		fr, ok := ch.forensicQueue.popForensic()
		if !ok {
			break
		}
		shards++
		if shards == 1 {
			firstOffset = fr.ClockOffsetMS
			firstState = fr.ClockSyncState
		} else {
			if (firstOffset == nil) != (fr.ClockOffsetMS == nil) ||
				(firstState == nil) != (fr.ClockSyncState == nil) ||
				(firstOffset != nil && *firstOffset != *fr.ClockOffsetMS) ||
				(firstState != nil && *firstState != *fr.ClockSyncState) {
				t.Fatalf("clock header differs across shards: first=(%v,%v) shard=(%v,%v)",
					firstOffset, firstState, fr.ClockOffsetMS, fr.ClockSyncState)
			}
		}
	}
	if shards < 2 {
		t.Fatalf("seal emitted %d shard(s), want at least 2", shards)
	}
}

func TestForensicRowWireUsesFlatPortFields(t *testing.T) {
	row := ForensicRow{
		UserID: 7, PortWeb: 1, PortDNS: 2, PortMail: 3,
		PortOtherLow: 4, PortHigh: 5, PortUDPOther: 6,
	}
	body, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"port_web", "port_dns", "port_mail", "port_other_low", "port_high", "port_udp_other",
	} {
		if _, ok := fields[field]; !ok {
			t.Errorf("wire JSON missing flat field %q: %s", field, body)
		}
	}
	if _, ok := fields["port_category_histogram"]; ok {
		t.Fatalf("wire JSON contains forbidden nested histogram: %s", body)
	}
}

func TestEmptyForensicWindowHasSingleExistenceReport(t *testing.T) {
	c, ch := testCollector(t)
	c.advance(testBase.Add(windowSize))
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("empty window did not enqueue a forensic existence report")
	}
	if fr.ShardIndex != 1 || fr.ShardTotal != 1 {
		t.Fatalf("empty-window shard identity=%d/%d, want 1/1", fr.ShardIndex, fr.ShardTotal)
	}
	if fr.Rows == nil || len(fr.Rows) != 0 {
		t.Fatalf("empty-window forensic_rows=%v, want an empty array", fr.Rows)
	}
	if _, ok := ch.forensicQueue.popForensic(); ok {
		t.Fatal("empty window emitted more than one report")
	}
}

func TestForensicShardJSONSizeBound(t *testing.T) {
	max := ^uint64(0)
	share := 1.0
	rows := make([]ForensicRow, 1100)
	for i := range rows {
		rows[i] = ForensicRow{UserID: i + 1,
			DestIPEstV4: &max, DestIPEstV6: &max, DestPrefixEstV4: &max,
			DestPrefixEstV6: &max, DestPortEst: &max, DestTop1Share: &share,
			DestTop5Share: &share, PortWeb: max, PortDNS: max, PortMail: max,
			PortOtherLow: max, PortHigh: max, PortUDPOther: max,
			TaxonomyDialFail: max, TaxonomyPolicyClose: max,
			TaxonomyEstablishedClose: max}
	}
	for _, chunk := range shardForensicRows(rows) {
		body, err := json.Marshal(ForensicReport{Type: "diag.forensic.v1", NodeID: 1,
			MachineID: int(^uint(0) >> 1), Token: strings.Repeat("x", 255),
			Generation: ^uint64(0), Start: testBase, End: testBase.Add(windowSize),
			Dropped: max, ObservedConnections: max, SketchOverflowUsers: max, Rows: chunk})
		if err != nil {
			t.Fatal(err)
		}
		if len(body) > ForensicShardMaxBytes {
			t.Fatalf("forensic shard JSON size=%d exceeds limit %d", len(body), ForensicShardMaxBytes)
		}
	}
}

func TestP02T1ResolvedDomainConnectionEntersIPSketchWithZeroDomainCount(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	domain := c.openDomain(testBase, 1001, src, dst, false, 443, "one.example")
	if domain == nil {
		t.Fatal("failed to open resolved domain session")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatalf("forensic report missing: %+v", fr)
	}
	row := fr.Rows[0]
	if row.DomainTargetSessions != 0 ||
		row.DestIPEstV4 == nil || *row.DestIPEstV4 != 1 ||
		row.DestPrefixEstV4 == nil || *row.DestPrefixEstV4 != 1 {
		t.Fatalf("resolved domain attribution mismatch: %+v", row)
	}
}

func TestP02T2UnresolvedCountAtObservationDoesNotRollBack(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	session := c.openDomain(testBase, 1001, src, netip.Addr{}, false, 443, "late.example")
	if session == nil {
		t.Fatal("failed to open unresolved domain session")
	}
	dst := netip.MustParseAddr("198.51.100.9")
	session.target = dst
	session.targetValid = true
	c.observeDomainForensic(session)
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatalf("forensic report missing: %+v", fr)
	}
	row := fr.Rows[0]
	if row.DomainTargetSessions != 1 {
		t.Fatalf("domain_target_sessions=%d, want 1 at attribution instant", row.DomainTargetSessions)
	}
	if row.DestIPEstV4 == nil || *row.DestIPEstV4 != 1 {
		t.Fatalf("later resolved IP did not join normal IP observation: %+v", row)
	}
}

func TestF3T1ExistingSketchWholeWindowSealSuppression(t *testing.T) {
	c, ch := testCollector(t)
	full, counts := c.ensureForensicUser(77)
	if full == nil || counts != nil {
		t.Fatal("failed to allocate existing full sketch")
	}
	full.ip4Observed = true
	full.portObserved = true
	full.histogram.Web = 3

	for i := 1; i <= MaxForensicOverflowUsers; i++ {
		c.markForensicDegraded(1000 + i)
	}
	_, used := agentForensicBudget.snapshot()
	leave := forensicCountsBudget - used[forensicCountsClass] - 64
	if leave > 0 {
		handle, ok := agentForensicBudget.reserveHandle(forensicCountsClass, leave)
		if !ok {
			t.Fatal("failed to exhaust counts budget")
		}
		defer agentForensicBudget.abortHandle(handle)
	}
	c.markForensicDegraded(77)
	if _, exists := c.forensicUsers.Get(77); !exists {
		t.Fatal("counterexample setup unexpectedly migrated the existing sketch")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("sealed report missing")
	}
	if !fr.SketchOverflowSaturated {
		t.Fatal("whole-window saturation header is false")
	}
	for _, row := range fr.Rows {
		if row.UserID == 77 &&
			(row.DestIPEstV4 != nil || row.DestIPEstV6 != nil ||
				row.DestPrefixEstV4 != nil || row.DestPrefixEstV6 != nil ||
				row.DestPortEst != nil || row.DestTop1Share != nil ||
				row.DestTop5Share != nil) {
			t.Fatalf("existing sketch leaked at seal: %+v", row)
		}
	}
}

func TestP02T3UnresolvedSessionAliveAtSealIsNotMissed(t *testing.T) {
	c, ch := testCollector(t)
	session := c.openDomain(testBase, 1001, netip.MustParseAddr("192.0.2.1"),
		netip.Addr{}, false, 443, "alive.example")
	if session == nil {
		t.Fatal("failed to open unresolved session")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatal("alive unresolved session report missing")
	}
	if fr.Rows[0].DomainTargetSessions != 1 {
		t.Fatalf("alive unresolved session domain count=%d, want 1", fr.Rows[0].DomainTargetSessions)
	}
}

func TestP02T4CarriedDomainClosingLaterDoesNotReaddDomainCount(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.Addr{}
	session := c.openDomain(testBase, 1001, src, dst, false, 443, "carried.example")
	if session == nil {
		t.Fatal("failed to open domain session")
	}
	c.advance(testBase.Add(windowSize))
	if _, ok := ch.forensicQueue.popForensic(); !ok {
		t.Fatal("first window report missing")
	}
	session.closeWithFacts(testBase.Add(windowSize+time.Second), false, ReasonEstablished)
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatal("second window report missing")
	}
	if fr.Rows[0].DomainTargetSessions != 0 {
		t.Fatalf("carried close re-added domain count: %+v", fr.Rows[0])
	}
	if fr.CarriedDomainUnattributedSessions != 1 {
		t.Fatalf("carried fact=%d, want 1", fr.CarriedDomainUnattributedSessions)
	}
}

func TestP02T5SpanningThreeWindowsCarriedFactPerWindow(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	session := c.openDomain(testBase, 1001, src, netip.Addr{}, false, 443, "three.example")
	if session == nil {
		t.Fatal("failed to open session")
	}
	for i := 1; i <= 3; i++ {
		if i > 1 {
			c.advance(testBase.Add(time.Duration(i-1) * windowSize))
			if _, ok := ch.forensicQueue.popForensic(); !ok {
				t.Fatalf("window %d transition report missing", i)
			}
		}
		c.sealForensic()
		fr, ok := ch.forensicQueue.popForensic()
		if !ok {
			t.Fatalf("window %d report missing", i)
		}
		want := uint64(0)
		if i > 1 {
			want = 1
		}
		if fr.CarriedDomainUnattributedSessions != want {
			t.Fatalf("window %d carried=%d, want %d", i, fr.CarriedDomainUnattributedSessions, want)
		}
	}
}

func TestP02T6ResolvedCarriedDomainCoexistsWithCarriedFact(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	session := c.openDomain(testBase, 1001, src, dst, false, 443, "resolved.example")
	if session == nil {
		t.Fatal("failed to open resolved domain")
	}
	c.advance(testBase.Add(windowSize))
	if _, ok := ch.forensicQueue.popForensic(); !ok {
		t.Fatal("first window report missing")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok || len(fr.Rows) != 1 {
		t.Fatal("second window report missing")
	}
	if fr.CarriedDomainUnattributedSessions != 1 {
		t.Fatalf("resolved carried fact=%d, want 1", fr.CarriedDomainUnattributedSessions)
	}
	if fr.Rows[0].DomainTargetSessions != 0 {
		t.Fatalf("resolved carried domain_target_sessions=%d, want 0", fr.Rows[0].DomainTargetSessions)
	}
}

func TestP02T7BudgetFailureDoesNotImpersonateIPUnavailability(t *testing.T) {
	c, ch := testCollector(t)
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.9")
	_, used := agentForensicBudget.snapshot()
	leave := forensicSketchBudget - used[forensicSketchClass] - 64
	if leave > 0 {
		handle, ok := agentForensicBudget.reserveHandle(forensicSketchClass, leave)
		if !ok {
			t.Fatal("failed to exhaust sketch budget")
		}
		defer agentForensicBudget.abortHandle(handle)
	}
	session := c.openDomain(testBase, 1001, src, dst, false, 443, "budget.example")
	if session == nil {
		t.Fatal("failed to open resolved domain session")
	}
	c.sealForensic()
	fr, ok := ch.forensicQueue.popForensic()
	if !ok {
		t.Fatal("budget-exhausted window report missing")
	}
	for _, row := range fr.Rows {
		if row.DomainTargetSessions != 0 {
			t.Fatalf("budget failure impersonated IP unavailability: %+v", row)
		}
	}
}
