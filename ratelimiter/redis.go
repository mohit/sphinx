package ratelimiter

import (
	"errors"
	"time"

	"github.com/Clever/leakybucket"
	"github.com/garyburd/redigo/redis"
)

// redisAddScript checks the remaining capacity, increments the counter and sets
// its expiry in one server-side step, so concurrent Sphinx instances sharing a
// key can never both spend the same slot.
//
// KEYS[1] bucket name
// ARGV[1] amount, ARGV[2] capacity, ARGV[3] expiry in milliseconds
// Returns {added (0 or 1), count, pttl}.
var redisAddScript = redis.NewScript(1, `
local amount = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local expiry = tonumber(ARGV[3])
local count = tonumber(redis.call('GET', KEYS[1]) or '0')
if count == nil then
  return redis.error_reply('bucket value is not an integer')
end
local added = 0
if amount <= capacity - math.min(count, capacity) then
  count = redis.call('INCRBY', KEYS[1], amount)
  added = 1
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl == -1 then
  redis.call('PEXPIRE', KEYS[1], expiry)
  ttl = expiry
end
return {added, count, ttl}
`)

type redisBucket struct {
	name      string
	capacity  uint
	remaining uint
	reset     time.Time
	rate      time.Duration
	pool      *redis.Pool
}

func (b *redisBucket) Capacity() uint {
	return b.capacity
}

func (b *redisBucket) Remaining() uint {
	return b.remaining
}

func (b *redisBucket) Reset() time.Time {
	return b.reset
}

func (b *redisBucket) state() leakybucket.BucketState {
	return leakybucket.BucketState{Capacity: b.capacity, Remaining: b.remaining, Reset: b.reset}
}

// Add atomically adds amount to the bucket, or returns leakybucket.ErrorFull
// without changing it when amount does not fit in the remaining capacity.
func (b *redisBucket) Add(amount uint) (leakybucket.BucketState, error) {
	conn := b.pool.Get()
	defer conn.Close()

	expiry := int64(b.rate / time.Millisecond)
	if expiry < 1 {
		expiry = 1
	}
	reply, err := redis.Int64s(redisAddScript.Do(conn, b.name, amount, b.capacity, expiry))
	if err != nil {
		return b.state(), err
	}
	if len(reply) != 3 {
		return b.state(), errors.New("unexpected reply from redis rate limit script")
	}
	added, count, ttl := reply[0], reply[1], reply[2]

	if count < 0 {
		count = 0
	}
	if uint64(count) >= uint64(b.capacity) {
		b.remaining = 0
	} else {
		b.remaining = b.capacity - uint(count)
	}
	if ttl > 0 {
		b.reset = time.Now().Add(time.Duration(ttl) * time.Millisecond)
	} else {
		b.reset = time.Now()
	}

	if added != 1 {
		return b.state(), leakybucket.ErrorFull
	}
	return b.state(), nil
}

// redisStorage is a leakybucket.Storage backed by redis that is safe to share
// between goroutines and between Sphinx instances.
type redisStorage struct {
	pool *redis.Pool
}

// Create returns a handle for the named bucket. The bucket's state is only
// read from redis as part of Add, so it cannot go stale between the capacity
// check and the increment.
func (s *redisStorage) Create(name string, capacity uint, rate time.Duration) (leakybucket.Bucket, error) {
	return &redisBucket{
		name:      name,
		capacity:  capacity,
		remaining: capacity,
		reset:     time.Now().Add(rate),
		rate:      rate,
		pool:      s.pool,
	}, nil
}

func newRedisStorage(network, address string) (*redisStorage, error) {
	timeout := 5 * time.Second
	s := &redisStorage{
		pool: redis.NewPool(func() (redis.Conn, error) {
			return redis.Dial(network, address, redis.DialReadTimeout(timeout), redis.DialWriteTimeout(timeout))
		}, 5),
	}
	// Connection errors only surface when a command is sent, so PING to fail fast
	// on an invalid address.
	conn := s.pool.Get()
	defer conn.Close()
	if _, err := conn.Do("PING"); err != nil {
		return nil, err
	}
	return s, nil
}
