package log3

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Browse offsets sidecar. The ring Row JSON schema is frozen
// (destlog evidence), so the intra-hour first/last offsets the
// BrowseLog design needs cannot ride inside ring records. Flush
// therefore persists them in per-hour sidecar files in the ring
// directory, keyed by the full row identity; the exporter joins
// them back onto ring rows after ReadSlice. Merging is min/max on
// both write and read, matching the lite-row merge on the panel.

func rowOffsetKey(row Row) string {
	return strings.Join([]string{
		strconv.Itoa(row.NodeID), strconv.Itoa(row.UserID), row.WindowStartUTC,
		row.DestDomain, row.DestIP, strconv.Itoa(row.DestPort), row.FactSource,
		strconv.Itoa(row.EntryMappingID), strconv.Itoa(row.EntryMappingVer),
		strconv.Itoa(row.AgentGeneration),
	}, "\x1f")
}

func browseOffsetsPath(dir string, hour int64) string {
	return filepath.Join(dir, fmt.Sprintf(".off-%d.json", hour))
}

func legacyBrowseOffsetsPath(dir string, hour int64) string {
	return filepath.Join(dir, fmt.Sprintf(".browseoff-%d.json", hour))
}

func loadBrowseOffsets(dir string, hour int64) map[string][2]int {
	migrateLegacyStateFile(dir, filepath.Base(browseOffsetsPath(dir, hour)), filepath.Base(legacyBrowseOffsetsPath(dir, hour)))
	out := map[string][2]int{}
	data, err := os.ReadFile(browseOffsetsPath(dir, hour))
	if err != nil {
		return out
	}
	_ = json.Unmarshal(data, &out)
	return out
}

func mergeBrowseOffsetsFile(dir string, hour int64, entries map[string][2]int) error {
	if len(entries) == 0 {
		return nil
	}
	merged := loadBrowseOffsets(dir, hour)
	for k, v := range entries {
		if cur, ok := merged[k]; ok {
			if v[0] < cur[0] {
				cur[0] = v[0]
			}
			if v[1] > cur[1] {
				cur[1] = v[1]
			}
			merged[k] = cur
		} else {
			merged[k] = v
		}
	}
	data, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	tmp := browseOffsetsPath(dir, hour) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, browseOffsetsPath(dir, hour))
}

// collectBrowseOffset accumulates one appended row's offsets into a
// per-hour map for a later mergeBrowseOffsetsFile call.
func collectBrowseOffset(dst map[int64]map[string][2]int, row Row) {
	hourTime, err := time.Parse(time.RFC3339, row.WindowStartUTC)
	if err != nil {
		return
	}
	hour := hourTime.Unix()
	m := dst[hour]
	if m == nil {
		m = make(map[string][2]int)
		dst[hour] = m
	}
	k := rowOffsetKey(row)
	cur, ok := m[k]
	if !ok {
		m[k] = [2]int{row.FirstOff, row.LastOff}
		return
	}
	if row.FirstOff < cur[0] {
		cur[0] = row.FirstOff
	}
	if row.LastOff > cur[1] {
		cur[1] = row.LastOff
	}
	m[k] = cur
}

// applyBrowseOffsets joins ring rows with their sidecar offsets in
// place. Rows without a sidecar entry keep zero offsets (degraded
// display on the panel, never wrong facts).
func applyBrowseOffsets(dir string, rows []Row) {
	byHour := map[int64]map[string][2]int{}
	for i := range rows {
		hourTime, err := time.Parse(time.RFC3339, rows[i].WindowStartUTC)
		if err != nil {
			continue
		}
		hour := hourTime.Unix()
		m, ok := byHour[hour]
		if !ok {
			m = loadBrowseOffsets(dir, hour)
			byHour[hour] = m
		}
		if off, ok := m[rowOffsetKey(rows[i])]; ok {
			rows[i].FirstOff = off[0]
			rows[i].LastOff = off[1]
		}
	}
}

// pruneBrowseOffsets removes sidecar files older than the ring
// retention window.
func pruneBrowseOffsets(dir string, now time.Time) {
	cutoff := HourStart(now.Add(-Retention - time.Hour)).Unix()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		var num string
		switch {
		case strings.HasPrefix(name, ".off-") && strings.HasSuffix(name, ".json"):
			num = strings.TrimSuffix(strings.TrimPrefix(name, ".off-"), ".json")
		case strings.HasPrefix(name, ".browseoff-") && strings.HasSuffix(name, ".json"):
			num = strings.TrimSuffix(strings.TrimPrefix(name, ".browseoff-"), ".json")
		default:
			continue
		}
		if h, err := strconv.ParseInt(num, 10, 64); err == nil && h < cutoff {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}
