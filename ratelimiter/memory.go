package ratelimiter

import (
	"sync"
	"time"

	"github.com/Clever/leakybucket"
)

// lockedStorage serializes Create on a storage that is not safe for concurrent
// use, such as leakybucket's memory store, whose bucket map is unsynchronized.
type lockedStorage struct {
	mu      sync.Mutex
	storage leakybucket.Storage
}

func (s *lockedStorage) Create(name string, capacity uint, rate time.Duration) (leakybucket.Bucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.storage.Create(name, capacity, rate)
}
