package diagnostics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"
)

// maxASNTableBytes bounds an externally supplied ASN table file. The
// embedded table is ~321 KiB; the cap leaves generous headroom while
// keeping a hostile or corrupt file from exhausting memory at load.
const maxASNTableBytes = 8 << 20

type category int

const (
	unclassified category = iota
	meta
	streaming
	p2pShape
	gaming
	other
	categoryCount
)

var categoryNames = [...]string{"unclassified", "meta", "streaming", "p2p_shape", "gaming", "other"}

//go:embed asn-ranges.json
var defaultTable []byte

type ASNTable struct {
	version int
	ranges  map[netip.Prefix]category
	lengths [2][]int
}

func LoadASNTable(path string) (*ASNTable, error) {
	data := defaultTable
	if path != "" {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read diagnostic ASN table: %w", err)
		}
		data, err = io.ReadAll(io.LimitReader(file, maxASNTableBytes+1))
		_ = file.Close()
		if err != nil {
			return nil, fmt.Errorf("cannot read diagnostic ASN table: %w", err)
		}
		if len(data) > maxASNTableBytes {
			return nil, errors.New("diagnostic ASN table exceeds size limit")
		}
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, err
	}
	var cfg struct {
		Version int
		Groups  map[string][]uint32
		Ranges  map[uint32][]string
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || cfg.Version < 1 || cfg.Version > 2147483647 {
		return nil, errors.New("invalid diagnostic ASN table")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("invalid diagnostic ASN table")
	}
	if len(cfg.Ranges) == 0 {
		return nil, errors.New("diagnostic ASN table has no ranges")
	}
	knownGroups := map[string]category{"meta": meta, "streaming": streaming}
	groups := make(map[uint32]category)
	for name, asns := range cfg.Groups {
		label, ok := knownGroups[name]
		if !ok {
			return nil, fmt.Errorf("unknown diagnostic ASN group %q", name)
		}
		for _, asn := range asns {
			if existing, dup := groups[asn]; dup && existing != label {
				return nil, fmt.Errorf("diagnostic ASN %d in conflicting groups", asn)
			}
			groups[asn] = label
		}
	}
	table := &ASNTable{version: cfg.Version, ranges: make(map[netip.Prefix]category)}
	var lengths [2][129]bool
	for asn, ranges := range cfg.Ranges {
		label, ok := groups[asn]
		if !ok {
			label = other
		}
		for _, raw := range ranges {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
				return nil, errors.New("invalid diagnostic ASN prefix")
			}
			if _, exists := table.ranges[prefix]; exists {
				return nil, errors.New("duplicate diagnostic ASN prefix")
			}
			table.ranges[prefix] = label
			family := 0
			if prefix.Addr().Is6() {
				family = 1
			}
			lengths[family][prefix.Bits()] = true
		}
	}
	for family, lengths := range lengths {
		for length := len(lengths) - 1; length >= 0; length-- {
			if lengths[length] {
				table.lengths[family] = append(table.lengths[family], length)
			}
		}
	}
	return table, nil
}

// rejectDuplicateJSONKeys walks the JSON token stream and fails when any
// single object repeats a key. encoding/json silently keeps the last
// value, which would let a duplicated group or range shadow the first.
func rejectDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return errors.New("invalid diagnostic ASN table")
		}
		switch token := token.(type) {
		case json.Delim:
			switch token {
			case '{':
				seen := make(map[string]bool)
				for decoder.More() {
					keyToken, err := decoder.Token()
					if err != nil {
						return errors.New("invalid diagnostic ASN table")
					}
					key, ok := keyToken.(string)
					if !ok {
						return errors.New("invalid diagnostic ASN table")
					}
					if seen[key] {
						return fmt.Errorf("duplicate key %q in diagnostic ASN table", key)
					}
					seen[key] = true
					if err := walk(); err != nil {
						return err
					}
				}
				if _, err := decoder.Token(); err != nil {
					return errors.New("invalid diagnostic ASN table")
				}
			case '[':
				for decoder.More() {
					if err := walk(); err != nil {
						return err
					}
				}
				if _, err := decoder.Token(); err != nil {
					return errors.New("invalid diagnostic ASN table")
				}
			}
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	return nil
}

// Lookup is bounded by address width, independent of table size.
func (t *ASNTable) lookup(addr netip.Addr) category {
	if t == nil {
		return unclassified
	}
	addr = addr.Unmap()
	family := 0
	if addr.Is6() {
		family = 1
	}
	for _, length := range t.lengths[family] {
		if label, ok := t.ranges[netip.PrefixFrom(addr, length).Masked()]; ok {
			return label
		}
	}
	return unclassified
}

type shape struct {
	udp                     bool
	up, down                uint64
	packets, small, in, out uint64
	previous                time.Time
	interval                time.Duration
	regular, gaps           uint64
}

func (s *shape) observe(now time.Time, n uint64, upload bool) {
	if upload {
		s.up += n
	} else {
		s.down += n
	}
	if !s.udp {
		return
	}
	s.packets++
	if upload {
		s.in++
		if !s.previous.IsZero() {
			gap := now.Sub(s.previous)
			if gap >= 0 {
				// A negative gap means the clock moved backwards: the
				// sample says nothing about spacing, so it is not
				// counted as a gap and the reference point is not
				// rewound.
				s.gaps++
				if gap >= time.Second && gap <= time.Minute {
					delta := gap - s.interval
					if s.interval != 0 && delta.Abs() <= s.interval/4 {
						s.regular++
					}
					s.interval = gap
				}
				s.previous = now
			}
		} else {
			s.previous = now
		}
	} else {
		s.out++
	}
	if n <= 512 {
		s.small++
	}
}

func classify(target category, s shape, duration time.Duration, segments, udp, total int) category {
	// Count invariants are guaranteed by the collector, but classify is
	// also exercised directly: impossible counts (negative, or more UDP
	// segments than total) must not feed the shape heuristics.
	plausible := segments >= 0 && udp >= 0 && total >= 0 && udp <= total
	switch {
	case target == meta:
		return meta
	case plausible && target == streaming && duration >= 30*time.Second && s.down > 0 && s.up <= s.down/4:
		return streaming
	case plausible && s.udp && segments >= 16 && udp*4 >= total*3 && s.in >= 4 && s.out >= 4 && s.small*4 >= s.packets*3:
		return p2pShape
	case plausible && s.udp && duration >= 30*time.Second && s.up+s.down <= 64<<10 && s.regular >= 3 && s.regular*4 >= s.gaps*3:
		return gaming
	case target != unclassified:
		return other
	default:
		return unclassified
	}
}
