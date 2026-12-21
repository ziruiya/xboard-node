package diagnostics

import (
	"time"
	"unsafe"
)

// intOpenTable is a fixed-capacity open-addressing table.  Capacity is the
// public length of its backing arrays and deletion never changes it.
type intOpenTable[V any] struct {
	keys     []int
	values   []V
	occupied []bool
	deleted  []bool
	length   int
}

func newIntOpenTable[V any](capacity int) *intOpenTable[V] {
	if capacity < 1 {
		capacity = 1
	}
	return &intOpenTable[V]{keys: make([]int, capacity), values: make([]V, capacity), occupied: make([]bool, capacity), deleted: make([]bool, capacity)}
}

// saturatingCost multiplies a per-slot size by a capacity, saturating at
// maxInt instead of overflowing: budget reservations take caller-supplied
// capacities and a wrapped (negative) charge would defeat the ceiling.
func saturatingCost(capacity, perSlot int) int {
	const maxInt = int(^uint(0) >> 1)
	if capacity > 0 && perSlot > 0 && capacity > maxInt/perSlot {
		return maxInt
	}
	return capacity * perSlot
}

// intOpenTableCost computes Cost() for a table of the given capacity
// without allocating it, so callers can RESERVE before allocating.
func intOpenTableCost[V any](capacity int) int {
	if capacity < 1 {
		capacity = 1
	}
	perSlot := int(unsafe.Sizeof(int(0))) + int(unsafe.Sizeof(*new(V))) + 2
	return saturatingCost(capacity, perSlot)
}

// sessionOpenTableCost is the no-allocation Cost() counterpart.
func sessionOpenTableCost[V any](capacity int) int {
	if capacity < 1 {
		capacity = 1
	}
	perSlot := int(unsafe.Sizeof((*Session)(nil))) + int(unsafe.Sizeof(*new(V))) + 2
	return saturatingCost(capacity, perSlot)
}

func (t *intOpenTable[V]) Len() int {
	if t == nil {
		return 0
	}
	return t.length
}

func (t *intOpenTable[V]) Capacity() int {
	if t == nil {
		return 0
	}
	return len(t.keys)
}

func (t *intOpenTable[V]) Cost() int {
	if t == nil {
		return 0
	}
	return len(t.keys)*int(unsafe.Sizeof(int(0))) +
		len(t.values)*int(unsafe.Sizeof(*new(V))) +
		len(t.occupied) + len(t.deleted)
}

func (t *intOpenTable[V]) Get(key int) (V, bool) {
	var zero V
	if t == nil || len(t.keys) == 0 {
		return zero, false
	}
	i := int(uint64(uint(key)) % uint64(len(t.keys)))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return zero, false
		}
		if t.keys[j] == key {
			return t.values[j], true
		}
	}
	return zero, false
}

func (t *intOpenTable[V]) Set(key int, value V) bool {
	if t == nil || len(t.keys) == 0 {
		return false
	}
	i := int(uint64(uint(key)) % uint64(len(t.keys)))
	firstDeleted := -1
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			if firstDeleted < 0 {
				firstDeleted = j
			}
			continue
		}
		if !t.occupied[j] {
			slot := j
			if firstDeleted >= 0 {
				slot = firstDeleted
			}
			t.keys[slot], t.values[slot], t.occupied[slot], t.deleted[slot] = key, value, true, false
			t.length++
			return true
		}
		if t.keys[j] == key {
			t.values[j] = value
			return true
		}
	}
	if firstDeleted >= 0 {
		t.keys[firstDeleted], t.values[firstDeleted], t.occupied[firstDeleted], t.deleted[firstDeleted] = key, value, true, false
		t.length++
		return true
	}
	return false
}

func (t *intOpenTable[V]) Delete(key int) bool {
	if t == nil || len(t.keys) == 0 {
		return false
	}
	i := int(uint64(uint(key)) % uint64(len(t.keys)))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return false
		}
		if t.keys[j] == key {
			var zero V
			t.keys[j], t.values[j], t.occupied[j] = 0, zero, false
			t.deleted[j] = true
			t.length--
			return true
		}
	}
	return false
}

func (t *intOpenTable[V]) Range(fn func(int, V) bool) {
	if t == nil {
		return
	}
	for i, occupied := range t.occupied {
		if occupied && !fn(t.keys[i], t.values[i]) {
			return
		}
	}
}

func (t *intOpenTable[V]) Repack(nextCapacity int) *intOpenTable[V] {
	// Repack must never lose entries: a target capacity below the live
	// length would make Set fail silently for the overflow.
	if t != nil && nextCapacity < t.length {
		nextCapacity = t.length
	}
	next := newIntOpenTable[V](nextCapacity)
	t.Range(func(key int, value V) bool {
		next.Set(key, value)
		return true
	})
	return next
}

// sessionOpenTable has the same explicit-capacity semantics for *Session keys.
type sessionOpenTable[V any] struct {
	keys     []*Session
	values   []V
	occupied []bool
	deleted  []bool
	length   int
}

func newSessionOpenTable[V any](capacity int) *sessionOpenTable[V] {
	if capacity < 1 {
		capacity = 1
	}
	return &sessionOpenTable[V]{keys: make([]*Session, capacity), values: make([]V, capacity), occupied: make([]bool, capacity), deleted: make([]bool, capacity)}
}

func (t *sessionOpenTable[V]) Capacity() int {
	if t == nil {
		return 0
	}
	return len(t.keys)
}
func (t *sessionOpenTable[V]) Len() int {
	if t == nil {
		return 0
	}
	return t.length
}
func (t *sessionOpenTable[V]) Cost() int {
	if t == nil {
		return 0
	}
	return len(t.keys)*int(unsafe.Sizeof((*Session)(nil))) +
		len(t.values)*int(unsafe.Sizeof(*new(V))) + len(t.occupied) + len(t.deleted)
}
func (t *sessionOpenTable[V]) Get(key *Session) (V, bool) {
	var zero V
	if t == nil || len(t.keys) == 0 {
		return zero, false
	}
	i := pointerHash(key, len(t.keys))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return zero, false
		}
		if t.keys[j] == key {
			return t.values[j], true
		}
	}
	return zero, false
}
func (t *sessionOpenTable[V]) Set(key *Session, value V) bool {
	if t == nil || len(t.keys) == 0 {
		return false
	}
	i := pointerHash(key, len(t.keys))
	firstDeleted := -1
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			if firstDeleted < 0 {
				firstDeleted = j
			}
			continue
		}
		if !t.occupied[j] {
			slot := j
			if firstDeleted >= 0 {
				slot = firstDeleted
			}
			t.keys[slot], t.values[slot], t.occupied[slot], t.deleted[slot] = key, value, true, false
			t.length++
			return true
		}
		if t.keys[j] == key {
			t.values[j] = value
			return true
		}
	}
	if firstDeleted >= 0 {
		t.keys[firstDeleted], t.values[firstDeleted], t.occupied[firstDeleted], t.deleted[firstDeleted] = key, value, true, false
		t.length++
		return true
	}
	return false
}
func (t *sessionOpenTable[V]) Delete(key *Session) bool {
	if t == nil || len(t.keys) == 0 {
		return false
	}
	i := pointerHash(key, len(t.keys))
	for probes := 0; probes < len(t.keys); probes++ {
		j := (i + probes) % len(t.keys)
		if t.deleted[j] {
			continue
		}
		if !t.occupied[j] {
			return false
		}
		if t.keys[j] == key {
			var zero V
			t.keys[j], t.values[j], t.occupied[j] = nil, zero, false
			t.deleted[j] = true
			t.length--
			return true
		}
	}
	return false
}
func (t *sessionOpenTable[V]) Range(fn func(*Session, V) bool) {
	if t == nil {
		return
	}
	for i, occupied := range t.occupied {
		if occupied && !fn(t.keys[i], t.values[i]) {
			return
		}
	}
}
func (t *sessionOpenTable[V]) Repack(next int) *sessionOpenTable[V] {
	// Same no-loss guarantee as intOpenTable.Repack.
	if t != nil && next < t.length {
		next = t.length
	}
	nextTable := newSessionOpenTable[V](next)
	t.Range(func(key *Session, value V) bool { nextTable.Set(key, value); return true })
	return nextTable
}

func pointerHash(key *Session, capacity int) int {
	if key == nil || capacity <= 0 {
		return 0
	}
	// Heap pointers are at least 16-byte aligned, so the raw address
	// modulo a small capacity clusters every key into a few slots.
	// Mix the high bits down before reducing.
	h := uint64(uintptr(unsafe.Pointer(key)))
	h ^= h >> 16
	h *= 0x9E3779B97F4A7C15
	h ^= h >> 29
	return int(h % uint64(capacity))
}

func intTimeCost(t *intOpenTable[time.Time]) int {
	if t == nil {
		return 0
	}
	return t.Cost()
}
