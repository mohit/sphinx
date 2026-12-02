package ratelimiter

import (
	"time"

	"github.com/Clever/leakybucket"
	"github.com/garyburd/redigo/redis"
)

// redisStorage matches github.com/Clever/leakybucket/redis, whose constructor
// cannot authenticate, and adds an optional AUTH password.
type redisStorage struct {
	pool *redis.Pool
}

type redisBucket struct {
	name                string
	capacity, remaining uint
	reset               time.Time
	rate                time.Duration
	pool                *redis.Pool
}

const redisTimeout = 5 * time.Second

func newRedisStorage(network, address, password string) (*redisStorage, error) {
	options := []redis.DialOption{
		redis.DialReadTimeout(redisTimeout),
		redis.DialWriteTimeout(redisTimeout),
	}
	if password != "" {
		options = append(options, redis.DialPassword(password))
	}
	s := &redisStorage{
		pool: redis.NewPool(func() (redis.Conn, error) {
			return redis.Dial(network, address, options...)
		}, 5),
	}
	// A pool only reports connection errors when a command is sent, so PING to
	// fail fast on a bad address or password.
	conn := s.pool.Get()
	defer conn.Close()
	if _, err := conn.Do("PING"); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *redisStorage) Create(name string, capacity uint, rate time.Duration) (leakybucket.Bucket, error) {
	conn := s.pool.Get()
	defer conn.Close()

	b := &redisBucket{
		name:      name,
		capacity:  capacity,
		remaining: capacity,
		reset:     time.Now().Add(rate),
		rate:      rate,
		pool:      s.pool,
	}
	count, err := redis.Uint64(conn.Do("GET", name))
	if err == redis.ErrNil {
		return b, nil
	} else if err != nil {
		return nil, err
	}
	ttl, err := redis.Int64(conn.Do("PTTL", name))
	if err != nil {
		return nil, err
	}
	b.remaining = capacity - minUint(capacity, uint(count))
	b.reset = time.Now().Add(time.Duration(ttl) * time.Millisecond)
	return b, nil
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

func (b *redisBucket) updateOldReset(conn redis.Conn) error {
	if b.reset.Unix() > time.Now().Unix() {
		return nil
	}
	ttl, err := redis.Int64(conn.Do("PTTL", b.name))
	if err != nil {
		return err
	}
	b.reset = time.Now().Add(time.Duration(ttl) * time.Millisecond)
	return nil
}

func (b *redisBucket) Add(amount uint) (leakybucket.BucketState, error) {
	conn := b.pool.Get()
	defer conn.Close()

	count, err := redis.Uint64(conn.Do("GET", b.name))
	if err == redis.ErrNil {
		b.remaining = b.capacity
	} else if err != nil {
		return b.state(), err
	} else {
		b.remaining = b.capacity - minUint(uint(count), b.capacity)
	}

	if amount > b.remaining {
		b.updateOldReset(conn)
		return b.state(), leakybucket.ErrorFull
	}

	expiry := int(b.rate / time.Millisecond)
	count, err = redis.Uint64(conn.Do("INCRBY", b.name, amount))
	if err != nil {
		return b.state(), err
	} else if uint(count) == amount {
		if _, err := conn.Do("PEXPIRE", b.name, expiry); err != nil {
			return b.state(), err
		}
	}

	b.updateOldReset(conn)
	b.remaining = b.capacity - minUint(uint(count), b.capacity)
	return b.state(), nil
}

func minUint(a, b uint) uint {
	if a < b {
		return a
	}
	return b
}
