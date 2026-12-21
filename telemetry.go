package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	telemetryMinRetentionMs  = 2 * 3600 * 1000
	telemetryHourRetentionMs = 10 * 86400 * 1000
)

type TelemetryService struct {
	store *Store
}

func NewTelemetryService(store *Store) *TelemetryService {
	return &TelemetryService{store: store}
}

func (t *TelemetryService) RecordEvent(nowMs int64, routeKind RouteKind, kind string, count int64, failover bool, latencyMs *int64) {
	if t == nil || t.store == nil {
		return
	}
	if count < 1 {
		count = 1
	}
	minTS := (nowMs / 60_000) * 60_000
	hourTS := (nowMs / 3_600_000) * 3_600_000

	d := MetricDelta{Total: count}
	switch kind {
	case "l1-hit":
		d.L1Hits = count
	case "l2-hit":
		d.L2Hits = count
	case "coalesced":
		d.Coalesced = count
	case "origin-ok":
		d.OriginOK = count
	case "origin-err":
		d.OriginErr = count
	}
	if failover {
		d.Failovers = count
	}
	if latencyMs != nil && *latencyMs >= 0 {
		d.LatencySumMs = *latencyMs
		d.LatencyCount = 1
	}
	switch routeKind {
	case RouteKey, RoutePrefetchKey:
		d.EPKey = count
	case RouteM3U8:
		d.EPM3U8 = count
	case RouteLyrics:
		d.EPLyrics = count
	case RouteStatus:
		d.EPStatus = count
	case RouteToken:
		d.EPToken = count
	}

	t.store.IncrementMetricBucket("m", minTS, d)
	t.store.IncrementMetricBucket("h", hourTS, d)
}

func (t *TelemetryService) RecordSourceOutcome(sourceID string, ok bool, failoverRescue bool, latencyMs int64, nowMs int64) {
	if t == nil || t.store == nil {
		return
	}
	t.store.RecordSourceMetric(sourceID, ok, failoverRescue, latencyMs, nowMs)
}

func (t *TelemetryService) DeleteSource(sourceID string) {
	if t == nil || t.store == nil {
		return
	}
	t.store.DeleteSourceMetric(sourceID)
}

func (t *TelemetryService) Sweep(nowMs int64) {
	if t == nil || t.store == nil {
		return
	}
	t.store.SweepMetrics(nowMs-telemetryMinRetentionMs, nowMs-telemetryHourRetentionMs)
}

func formatBucketLabel(tsMs int64, rng TelemetryRange) string {
	tm := time.UnixMilli(tsMs).UTC()
	if rng == Range7D {
		return tm.Format("01-02")
	}
	return tm.Format("15:04")
}

func (t *TelemetryService) Query(rng TelemetryRange, nowMs int64) TelemetrySummary {
	var stepMs int64
	var count int
	var gran string

	switch rng {
	case Range1H:
		stepMs = 2 * 60_000
		count = 30
		gran = "m"
	case Range7D:
		stepMs = 86_400_000
		count = 7
		gran = "h"
	default:
		rng = Range24H
		stepMs = 3_600_000
		count = 24
		gran = "h"
	}

	endSlot := (nowMs / stepMs) * stepMs
	startSlot := endSlot - int64(count-1)*stepMs

	grouped := make(map[int64]*MetricDelta, count)
	for i := 0; i < count; i++ {
		grouped[startSlot+int64(i)*stepMs] = &MetricDelta{}
	}

	if t != nil && t.store != nil {
		for _, r := range t.store.readMetricBuckets(gran, startSlot) {
			slot := (r.bucketTS / stepMs) * stepMs
			if dst, ok := grouped[slot]; ok {
				dst.Total += r.Total
				dst.L1Hits += r.L1Hits
				dst.L2Hits += r.L2Hits
				dst.Coalesced += r.Coalesced
				dst.OriginOK += r.OriginOK
				dst.OriginErr += r.OriginErr
				dst.Failovers += r.Failovers
				dst.LatencySumMs += r.LatencySumMs
				dst.LatencyCount += r.LatencyCount
				dst.EPKey += r.EPKey
				dst.EPM3U8 += r.EPM3U8
				dst.EPLyrics += r.EPLyrics
				dst.EPStatus += r.EPStatus
				dst.EPToken += r.EPToken
			}
		}
	}

	sum := TelemetrySummary{
		Range:  rng,
		Series: make([]TelemetryBucketPoint, 0, count),
	}
	var latSum, latCnt int64
	for i := 0; i < count; i++ {
		ts := startSlot + int64(i)*stepMs
		b := grouped[ts]
		sum.TotalRequests += b.Total
		sum.L1Hits += b.L1Hits
		sum.L2Hits += b.L2Hits
		sum.Coalesced += b.Coalesced
		sum.OriginOK += b.OriginOK
		sum.OriginErr += b.OriginErr
		sum.Failovers += b.Failovers
		latSum += b.LatencySumMs
		latCnt += b.LatencyCount
		sum.Endpoints.Key += b.EPKey
		sum.Endpoints.M3U8 += b.EPM3U8
		sum.Endpoints.Lyrics += b.EPLyrics
		sum.Endpoints.Status += b.EPStatus
		sum.Endpoints.Token += b.EPToken

		hits := b.L1Hits + b.L2Hits + b.Coalesced
		var hr float64
		if b.Total > 0 {
			hr = float64(hits*1000/b.Total) / 10.0
		}
		var avg *int64
		if b.LatencyCount > 0 {
			v := b.LatencySumMs / b.LatencyCount
			avg = &v
		}
		sum.Series = append(sum.Series, TelemetryBucketPoint{
			TS:           ts,
			Label:        formatBucketLabel(ts, rng),
			Total:        b.Total,
			L1Hits:       b.L1Hits,
			L2Hits:       b.L2Hits,
			Coalesced:    b.Coalesced,
			OriginOK:     b.OriginOK,
			OriginErr:    b.OriginErr,
			Failovers:    b.Failovers,
			HitRate:      hr,
			AvgLatencyMs: avg,
		})
	}

	sum.CacheHits = sum.L1Hits + sum.L2Hits + sum.Coalesced
	if sum.TotalRequests > 0 {
		sum.HitRate = float64(sum.CacheHits*1000/sum.TotalRequests) / 10.0
	}
	if latCnt > 0 {
		v := latSum / latCnt
		sum.AvgLatencyMs = &v
	}
	if t != nil && t.store != nil {
		sum.Sources = t.store.readSourceMetrics()
	}
	return sum
}

func getOSName() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			full := strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
			parts := strings.Fields(full)
			if len(parts) > 0 {
				return parts[0]
			}
			return full
		}
	}
	return runtime.GOOS
}

func readCPUSample() (uint64, uint64) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	if scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 4 && fields[0] == "cpu" {
			var idle, total uint64
			for i := 1; i < len(fields); i++ {
				val, _ := strconv.ParseUint(fields[i], 10, 64)
				total += val
				if i == 4 {
					idle += val
				}
			}
			return idle, total
		}
	}
	return 0, 0
}

func readMemUsage() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	var total, avail float64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) < 2 {
			continue
		}
		if parts[0] == "MemTotal:" {
			total, _ = strconv.ParseFloat(parts[1], 64)
		} else if parts[0] == "MemAvailable:" {
			avail, _ = strconv.ParseFloat(parts[1], 64)
		}
	}
	if total > 0 {
		return ((total - avail) / total) * 100
	}
	return 0
}

func readNetStats() (uint64, uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	var rx, tx uint64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, ":") {
			continue
		}
		cleanParts := strings.Fields(strings.ReplaceAll(line, ":", " "))
		if len(cleanParts) < 10 || strings.HasPrefix(cleanParts[0], "lo") {
			continue
		}
		r, _ := strconv.ParseUint(cleanParts[1], 10, 64)
		t, _ := strconv.ParseUint(cleanParts[9], 10, 64)
		rx += r
		tx += t
	}
	return rx, tx
}

func formatProcessSpeed(bytesPerSec uint64) string {
	if bytesPerSec < 1024 {
		return fmt.Sprintf("%d B/s", bytesPerSec)
	}
	k := float64(bytesPerSec) / 1024
	if k < 1024 {
		return fmt.Sprintf("%.1f KB/s", k)
	}
	return fmt.Sprintf("%.1f MB/s", k/1024)
}

func StartMonitors(ctx context.Context, manager *Manager, telemetry *TelemetryService, hub *Hub) {
	go func() {
		prevIdle, prevTotal := readCPUSample()
		prevRx, prevTx := readNetStats()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				currIdle, currTotal := readCPUSample()
				idleDiff := float64(currIdle - prevIdle)
				totalDiff := float64(currTotal - prevTotal)
				cpuUsage := 0.0
				if totalDiff > 0 {
					cpuUsage = (1.0 - (idleDiff / totalDiff)) * 100.0
				}
				prevIdle, prevTotal = currIdle, currTotal

				memUsage := readMemUsage()
				currRx, currTx := readNetStats()
				downRate := float64(currRx-prevRx) / 2.0
				upRate := float64(currTx-prevTx) / 2.0
				prevRx, prevTx = currRx, currTx

				if hub != nil {
					hub.BroadcastSystemStats(SystemStats{
						OSInfo:      manager.ServerOS,
						CPUUsage:    cpuUsage,
						MemUsage:    memUsage,
						NetDownRate: downRate,
						NetUpRate:   upRate,
					})
				}
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(2 * time.Second)
		sweepTicker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		defer sweepTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sweepTicker.C:
				if telemetry != nil {
					telemetry.Sweep(time.Now().UnixMilli())
				}
			case <-ticker.C:
				procs := manager.GetAllProcesses()
				batch := make([]ProcessSnapshot, 0, len(procs))
				for _, p := range procs {
					p.mutex.Lock()
					if p.isRemoved || p.State == StateRemoved {
						p.mutex.Unlock()
						continue
					}
					if p.State == StateRunning {
						currBytes := atomic.LoadUint64(&p.ProxyBytesSent)
						var diff uint64
						if p.prevBytes > 0 && currBytes >= p.prevBytes {
							diff = (currBytes - p.prevBytes) / 2
						}
						p.prevBytes = currBytes
						p.NetSpeed = formatProcessSpeed(diff)
						p.mutex.Unlock()
						batch = append(batch, p.Snapshot())
					} else {
						p.prevBytes = 0
						if p.NetSpeed != "N/A" {
							p.NetSpeed = "N/A"
							p.mutex.Unlock()
							batch = append(batch, p.Snapshot())
						} else {
							p.mutex.Unlock()
						}
					}
				}
				if hub != nil && len(batch) > 0 {
					hub.BroadcastStateBatch(batch)
				}
			}
		}
	}()
}