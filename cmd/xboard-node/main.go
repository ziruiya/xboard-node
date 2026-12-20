package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/machine"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/relay"
	"github.com/cedar2025/xboard-node/internal/service"
)

var (
	version   = "dev"
	buildTime = "unknown"
)

// exitGenerationLease signals that startup could not claim exclusive state ownership.
const exitGenerationLease = 3

func main() {
	configPath := flag.String("c", "config.yml", "config file path")
	showVersion := flag.Bool("v", false, "show version")
	flag.Parse()

	if *showVersion {
		fmt.Printf("xboard-node %s (built %s)\n", version, buildTime)
		os.Exit(0)
	}

	rootCfg, err := config.LoadRoot(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	instances, err := rootCfg.NormalizeInstances()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to normalize config: %v\n", err)
		os.Exit(1)
	}
	config.InitLogger(instances[0].Log)

	// Apply runtime memory tuning before anything else allocates.
	applyRuntimeConfig(instances[0].Runtime)

	if err := config.ValidateStartupLayout(instances); err != nil {
		nlog.Core().Error("startup layout validation failed", "error", err)
		os.Exit(1)
	}
	runWithReload(instances, *configPath)
}

// runWithReload restarts all node services when the config file changes.
func runWithReload(instances []*config.Config, configPath string) {
	var healthSrv *http.Server
	var healthPort int
	var healthReady atomic.Bool
	startHealth := func(port int) {
		if port <= 0 {
			// F-N-01-104: forget the previous port so a later reload back
			// to that same port restarts the listener instead of being
			// mistaken for "already running".
			healthPort = 0
			return
		}
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			nlog.Core().Error("failed to start health check listener", "port", port, "error", err)
			os.Exit(1)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			// F-N-01-94: /healthz is only "ok" once this generation's
			// services are actually running; before that report 503 so
			// readiness probes do not pass against an empty process.
			if !healthReady.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				w.Write([]byte(`{"status":"starting"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"status":"ok"}`))
		})
		healthSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		healthPort = port
		srv := healthSrv
		go func() {
			nlog.Core().Debug(fmt.Sprintf("health check listening on :%d", port))
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				nlog.Core().Warn("health check server stopped", "error", err)
			}
		}()
	}

	defer func() {
		if healthSrv != nil {
			healthSrv.Close()
		}
	}()

	for {
		// Preflight all generations before starting any instance in this process.
		machines := make(map[*config.Config]*machine.Orchestrator)
		managers := make(map[*config.Config]*relay.Manager)
		var releases []func()
		for _, instance := range instances {
			var release func()
			var err error
			if instance.IsMachineMode() {
				orch := machine.New(instance)
				machines[instance] = orch
				managers[instance], release, err = orch.AcquireGeneration()
			} else {
				release, err = relay.AcquireGeneration(instance.Kernel.ConfigDir)
			}
			if err != nil {
				nlog.Core().Error("relay cannot acquire traffic state. xboard-node process exiting before startup", "instance", instance.InstanceID, "error", err)
				os.Exit(exitGenerationLease)
			}
			releases = append(releases, release)
		}

		ctx, cancel := context.WithCancel(context.Background())

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

		reloadCh := make(chan []*config.Config, 1)

		watcher, err := config.WatchConfigRoot(ctx, configPath, func(newCfg []*config.Config) {
			enqueueReload(reloadCh, newCfg)
		})
		if err != nil {
			nlog.Core().Warn("config watcher unavailable, hot-reload disabled", "error", err)
		}

		genDone := make(chan struct{})
		go func() {
			select {
			case sig := <-sigCh:
				nlog.Core().Info(fmt.Sprintf("received %v, shutting down...", sig))
				cancel()

				select {
				case sig = <-sigCh:
					nlog.Core().Warn("received second signal, forcing exit", "signal", sig)
					os.Exit(1)
				case <-genDone:
					// Generation ended without a shutdown (a reload
					// raced the signal): the force-exit timer belongs
					// to the old generation and must not kill the new
					// one (F-N-01-102).
					return
				case <-time.After(15 * time.Second):
					nlog.Core().Error("shutdown timed out after 15s, forcing exit")
					os.Exit(2)
				}
			case <-ctx.Done():
			}
		}()

		if instances[0].HealthPort != healthPort {
			if healthSrv != nil {
				healthSrv.Close()
				healthSrv = nil
			}
			startHealth(instances[0].HealthPort)
		}

		// F-N-01-105: every expanded node goroutine (and every machine
		// instance) may send on errCh, so size it for the expanded count,
		// not the instance count — an undersized buffer deadlocks shutdown.
		errCap := 0
		for _, instance := range instances {
			if instance.IsMachineMode() {
				errCap++
			} else {
				errCap += len(instance.ExpandNodes())
			}
		}
		if errCap < 1 {
			errCap = 1
		}
		errCh := make(chan error, errCap)
		doneCh := make(chan struct{})
		var wg sync.WaitGroup
		for _, instanceCfg := range instances {
			instanceCfg := instanceCfg
			wg.Add(1)
			go func() {
				defer wg.Done()
				if instanceCfg.IsMachineMode() {
					nlog.Core().Info("starting machine instance", "instance", instanceCfg.InstanceID, "machine_id", instanceCfg.Machine.MachineID, "panel_url", instanceCfg.Panel.URL)
					if err := machines[instanceCfg].RunWithGeneration(ctx, managers[instanceCfg]); err != nil {
						nlog.Core().Error("machine instance exited with error", "instance", instanceCfg.InstanceID, "error", err)
						errCh <- err
						cancel()
					}
					return
				}
				nodes := instanceCfg.ExpandNodes()
				nlog.Core().Info("starting node instance", "instance", instanceCfg.InstanceID, "nodes", len(nodes), "panel_url", instanceCfg.Panel.URL)
				var instanceWG sync.WaitGroup
				for idx, nodeCfg := range nodes {
					nodeCfg := nodeCfg
					instanceWG.Add(1)
					go func(idx int) {
						defer instanceWG.Done()
						if idx > 0 {
							delay := time.Duration(idx) * 250 * time.Millisecond
							if delay > 2*time.Second {
								delay = 2 * time.Second
							}
							select {
							case <-time.After(delay):
							case <-ctx.Done():
								return
							}
						}
						svc := service.New(nodeCfg)
						if err := svc.Run(ctx); err != nil {
							nlog.Core().Error("node service exited with error", "instance", nodeCfg.InstanceID, "node_id", nodeCfg.Panel.NodeID, "error", err)
							errCh <- err
							cancel()
						}
					}(idx)
				}
				instanceWG.Wait()
			}()
		}
		go func() { wg.Wait(); close(doneCh) }()
		healthReady.Store(true)

		var newInstances []*config.Config
		select {
		case newInstances = <-reloadCh:
			nlog.Core().Info("config changed, restarting all services...")
			cancel()
			// F-N-01-109: bound the wait — a service that ignores ctx
			// must not wedge the reload loop forever.
			select {
			case <-doneCh:
			case <-time.After(30 * time.Second):
				nlog.Core().Warn("timed out waiting for services to stop during reload, proceeding with new generation")
			}
		case <-doneCh:
		}
		healthReady.Store(false)
		close(genDone)

		for _, release := range releases {
			release()
		}
		signal.Stop(sigCh)
		if watcher != nil {
			watcher.Stop()
		}

		if newInstances == nil {
			close(errCh)
			if err := <-errCh; err != nil {
				os.Exit(1)
			}
			nlog.Core().Info("stopped")
			return
		}

		config.InitLogger(newInstances[0].Log)
		applyRuntimeConfig(newInstances[0].Runtime)
		instances = newInstances
		nlog.Core().Info("reload complete, services restarting with new config")
	}
}

// enqueueReload offers a fresh config snapshot to the reload loop. When a
// snapshot is already pending, it is replaced by the newer one so the final
// on-disk version is never silently dropped (F-N-01-101).
func enqueueReload(reloadCh chan []*config.Config, newCfg []*config.Config) {
	select {
	case reloadCh <- newCfg:
		return
	default:
	}
	select {
	case <-reloadCh:
	default:
	}
	select {
	case reloadCh <- newCfg:
	default:
	}
}

// applyRuntimeConfig wires up Go runtime memory limits from the config file.
// Both settings can also be overridden by environment variables (GOMEMLIMIT /
// GOGC) — the env vars take precedence because Go's runtime reads them before
// we can call these functions, but we set them here for completeness and so
// the values are logged.
func applyRuntimeConfig(rt config.RuntimeConfig) {
	// GOGC
	if rt.GoGCPercent > 0 {
		prev := debug.SetGCPercent(rt.GoGCPercent)
		nlog.Core().Info("runtime: GOGC set", "gogc", rt.GoGCPercent, "prev", prev)
	}

	// GOMEMLIMIT — parse human-readable size string (e.g. "30MiB")
	if rt.GoMemLimit != "" {
		limit, err := parseMemLimit(rt.GoMemLimit)
		if err != nil {
			nlog.Core().Warn("runtime: invalid gomemlimit, ignoring", "value", rt.GoMemLimit, "error", err)
		} else {
			prev := debug.SetMemoryLimit(limit)
			nlog.Core().Info("runtime: GOMEMLIMIT set",
				"limit", rt.GoMemLimit,
				"bytes", limit,
				"prev_bytes", prev,
			)
		}
	}
}

// parseMemLimit converts a human-readable size string to bytes.
// Supported suffixes: B, KiB, MiB, GiB, TiB (case-insensitive).
func parseMemLimit(s string) (int64, error) {
	s = strings.TrimSpace(s)
	suffixes := []struct {
		suffix string
		mult   int64
	}{
		{"TiB", 1 << 40},
		{"GiB", 1 << 30},
		{"MiB", 1 << 20},
		{"KiB", 1 << 10},
		{"B", 1},
	}
	upper := strings.ToUpper(s)
	for _, sf := range suffixes {
		if strings.HasSuffix(upper, strings.ToUpper(sf.suffix)) {
			numStr := strings.TrimSuffix(upper, strings.ToUpper(sf.suffix))
			numStr = strings.TrimSpace(numStr)
			var n int64
			if _, err := fmt.Sscanf(numStr, "%d", &n); err != nil {
				return 0, fmt.Errorf("parse number %q: %w", numStr, err)
			}
			return n * sf.mult, nil
		}
	}
	// No suffix: treat as raw bytes.
	var n int64
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return 0, fmt.Errorf("unrecognised size format %q", s)
	}
	return n, nil
}
