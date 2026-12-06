// Package memorystore provides a bounded, thread-safe, in-memory leakybucket.Storage.
//
// Buckets whose reset time has passed are discarded, and the number of retained buckets is
// capped: when the store is full the least recently used bucket is evicted. Bucket names are
// stored as fixed-size digests so that the size of request data used to build a name does not
// affect how much memory a bucket retains.
package memorystore

import (
	"container/list"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/Clever/leakybucket"
)

// DefaultMaxBuckets is the bucket cap used when none is configured.
const DefaultMaxBuckets = 10000

// sweepInterval bounds how often a full scan for expired buckets may run.
const sweepInterval = time.Second

type entry struct {
	key       string
	capacity  uint
	remaining uint
	reset     time.Time
	rate      time.Duration
	elem      *list.Element
}

// Storage is a bounded in-memory leaky bucket factory. It is safe for concurrent use.
type Storage struct {
	mu         sync.Mutex
	maxBuckets int
	buckets    map[string]*entry
	lru        *list.List // front is most recently used; values are *entry
	nextSweep  time.Time
}

// New returns a Storage that retains at most maxBuckets buckets.
func New(maxBuckets int) (*Storage, error) {
	if maxBuckets < 1 {
		return nil, errors.New("memory storage max-buckets must be at least 1")
	}
	return &Storage{
		maxBuckets: maxBuckets,
		buckets:    make(map[string]*entry),
		lru:        list.New(),
	}, nil
}

func digest(name string) string {
	sum := sha256.Sum256([]byte(name))
	return string(sum[:])
}

// Create finds or creates the bucket with the given name.
func (s *Storage) Create(name string, capacity uint, rate time.Duration) (leakybucket.Bucket, error) {
	b := &bucket{store: s, key: digest(name), capacity: capacity, rate: rate}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findOrInsert(b, time.Now())
	return b, nil
}

// findOrInsert must be called with s.mu held.
func (s *Storage) findOrInsert(b *bucket, now time.Time) *entry {
	s.sweepExpired(now)
	if e, ok := s.buckets[b.key]; ok {
		s.lru.MoveToFront(e.elem)
		return e
	}
	for len(s.buckets) >= s.maxBuckets {
		s.remove(s.lru.Back().Value.(*entry))
	}
	e := &entry{
		key:       b.key,
		capacity:  b.capacity,
		remaining: b.capacity,
		reset:     now.Add(b.rate),
		rate:      b.rate,
	}
	e.elem = s.lru.PushFront(e)
	s.buckets[e.key] = e
	return e
}

// sweepExpired must be called with s.mu held. Dropping a bucket past its reset time loses no
// state: the next Add to it would refill it anyway.
func (s *Storage) sweepExpired(now time.Time) {
	if now.Before(s.nextSweep) {
		return
	}
	s.nextSweep = now.Add(sweepInterval)
	for el := s.lru.Back(); el != nil; {
		prev := el.Prev()
		if e := el.Value.(*entry); now.After(e.reset) {
			s.remove(e)
		}
		el = prev
	}
}

func (s *Storage) remove(e *entry) {
	s.lru.Remove(e.elem)
	delete(s.buckets, e.key)
}

// bucket is a handle to a named bucket. Every operation resolves the name under the store lock,
// so a bucket that was swept or evicted after Create is transparently recreated rather than
// updated while detached from the store.
type bucket struct {
	store    *Storage
	key      string
	capacity uint
	rate     time.Duration
}

func (b *bucket) state() leakybucket.BucketState {
	b.store.mu.Lock()
	defer b.store.mu.Unlock()
	if e, ok := b.store.buckets[b.key]; ok {
		return leakybucket.BucketState{Capacity: e.capacity, Remaining: e.remaining, Reset: e.reset}
	}
	return leakybucket.BucketState{Capacity: b.capacity, Remaining: b.capacity, Reset: time.Now().Add(b.rate)}
}

// Capacity of the bucket.
func (b *bucket) Capacity() uint {
	return b.state().Capacity
}

// Remaining space in the bucket.
func (b *bucket) Remaining() uint {
	return b.state().Remaining
}

// Reset returns when the bucket will be drained.
func (b *bucket) Reset() time.Time {
	return b.state().Reset
}

// Add to the bucket.
func (b *bucket) Add(amount uint) (leakybucket.BucketState, error) {
	s := b.store
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	e := s.findOrInsert(b, now)
	if now.After(e.reset) {
		e.reset = now.Add(e.rate)
		e.remaining = e.capacity
	}
	if amount > e.remaining {
		return leakybucket.BucketState{Capacity: e.capacity, Remaining: e.remaining, Reset: e.reset}, leakybucket.ErrorFull
	}
	e.remaining -= amount
	return leakybucket.BucketState{Capacity: e.capacity, Remaining: e.remaining, Reset: e.reset}, nil
}
