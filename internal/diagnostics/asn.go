package diagnostics

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"time"
)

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
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, errors.New("cannot read diagnostic ASN table")
		}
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
	groups := make(map[uint32]category)
	for name, label := range map[string]category{"meta": meta, "streaming": streaming} {
		for _, asn := range cfg.Groups[name] {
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
			if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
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

// Lookup is bounded by address width, independent of table size.
func (t *ASNTable) lookup(addr netip.Addr) category {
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
			s.gaps++
			if gap >= time.Second && gap <= time.Minute {
				delta := gap - s.interval
				if s.interval != 0 && delta.Abs() <= s.interval/4 {
					s.regular++
				}
				s.interval = gap
			}
		}
		s.previous = now
	} else {
		s.out++
	}
	if n <= 512 {
		s.small++
	}
}

func classify(target category, s shape, duration time.Duration, segments, udp, total int) category {
	switch {
	case target == meta:
		return meta
	case target == streaming && duration >= 30*time.Second && s.down > 0 && s.up <= s.down/4:
		return streaming
	case s.udp && segments >= 16 && udp*4 >= total*3 && s.in >= 4 && s.out >= 4 && s.small*4 >= s.packets*3:
		return p2pShape
	case s.udp && duration >= 30*time.Second && s.up+s.down <= 64<<10 && s.regular >= 3 && s.regular*4 >= s.gaps*3:
		return gaming
	case target != unclassified:
		return other
	default:
		return unclassified
	}
}
