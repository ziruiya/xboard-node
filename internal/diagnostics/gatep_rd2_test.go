//go:build linux

package diagnostics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

type gatePResult struct {
	Opened, ReportedObserved, TailOpened      uint64
	TailState                                 WindowState
	TailShards                                int
	Dropped                                   uint64
	CPUOneCore, CPU8Thread, LoadSeconds, Rate float64
	PeakHeap, PeakLedger                      uint64
	PeakRSSKiB                                int64
}

func gatePCPU() float64 {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		panic(err)
	}
	return float64(usage.Utime.Nano()+usage.Stime.Nano()) / float64(time.Second)
}

func gatePRun(t *testing.T, on bool, duration, firstBoundary time.Duration) gatePResult {
	t.Helper()
	resetA3TestLedger(t)
	var mu sync.Mutex
	windows := make(map[time.Time]ForensicReport)
	var dropped uint64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var report ForensicReport
		if err := json.NewDecoder(req.Body).Decode(&report); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if report.Type == "diag.forensic.v1" {
			mu.Lock()
			if previous, exists := windows[report.Start]; exists && previous.ObservedConnections != report.ObservedConnections {
				t.Errorf("inconsistent observed counts for window %s", report.Start)
			}
			windows[report.Start] = report
			dropped = max(dropped, report.Dropped)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"ack":true,"code":"QUEUED"}`)
	}))
	defer server.Close()
	ch := rd2ActiveChannel(t, t.TempDir(), 602)
	rd2UseReceiver(ch, server)
	stopChannel, channelDone := rdRunChannel(t, ch)
	defer stopChannel()
	c := rd2Collector(t, ch, 42)
	if !on {
		c.SetForensicEnabled(false)
	}
	now := time.Now().UTC()
	c.mu.Lock()
	c.start, c.since, c.last = now.Add(firstBoundary-windowSize), now, now
	c.mu.Unlock()
	stopCollector, collectorDone := rd2RunCollector(t, c)
	defer stopCollector()

	var result gatePResult
	stopSample, sampleDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampleDone)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			result.PeakHeap = max(result.PeakHeap, mem.HeapInuse)
			ledger, _ := agentForensicBudget.snapshot()
			result.PeakLedger = max(result.PeakLedger, uint64(ledger))
			select {
			case <-stopSample:
				return
			case <-ticker.C:
			}
		}
	}()
	cpu := gatePCPU()
	start := time.Now()
	for i := 0; i < int(duration/time.Millisecond); i++ {
		if wait := time.Until(start.Add(time.Duration(i) * time.Millisecond)); wait > 0 {
			time.Sleep(wait)
		}
		s := c.Open(1+i%900, rd2A2Source, rd2A2Target, false, 443)
		if s == nil {
			t.Error("collector rejected an open")
			break
		}
		result.Opened++
		s.CloseWithReason(ReasonEstablished)
	}
	result.LoadSeconds = time.Since(start).Seconds()
	result.Rate = float64(result.Opened) / result.LoadSeconds
	result.CPUOneCore = 100 * (gatePCPU() - cpu) / result.LoadSeconds
	result.CPU8Thread = result.CPUOneCore / 8
	stopCollector()
	rd2Await(t, collectorDone, 3*time.Second, "collector shutdown")
	c.mu.Lock()
	tailStart := c.start
	result.TailOpened, result.TailState = c.observed, c.windowState
	c.mu.Unlock()
	rdWaitFor(t, "drain delivered forensic windows", func() bool {
		return ch.forensicQueue.len() == 0 && !ch.forensicPending.Load()
	})
	stopChannel()
	rd2Await(t, channelDone, 3*time.Second, "channel shutdown")
	close(stopSample)
	<-sampleDone
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	result.PeakRSSKiB = usage.Maxrss
	mu.Lock()
	for start, report := range windows {
		result.ReportedObserved += report.ObservedConnections
		if start.Equal(tailStart) {
			result.TailShards++
		}
	}
	result.Dropped = max(dropped, ch.forensicDrops.Load())
	mu.Unlock()
	if result.PeakLedger > ForensicMemoryBudget || result.Dropped != 0 || result.Rate < 990 {
		t.Fatalf("Gate-P budget, loss or load failure: %+v", result)
	}
	if on && (result.TailState != WindowAbandoned || result.TailShards != 0 ||
		result.ReportedObserved == 0 || result.TailOpened == 0 || result.Opened != result.ReportedObserved+result.TailOpened) {
		t.Fatalf("Gate-P tail accounting failure: %+v", result)
	}
	return result
}

func TestRD2GatePTailWindowExact(t *testing.T) {
	t.Logf("Gate-P tail smoke %+v", gatePRun(t, true, 4*time.Second, time.Second))
}

func TestRD2GateP600s(t *testing.T) {
	mode := os.Getenv("RD2_GATEP")
	if mode == "" {
		t.Skip("set RD2_GATEP=off or on for an isolated 600-second measurement")
	}
	if mode != "off" && mode != "on" {
		t.Fatalf("invalid RD2_GATEP mode %q", mode)
	}
	result := gatePRun(t, mode == "on", 600*time.Second, 15*time.Second)
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Gate-P %s %s", mode, data)
}
