package ratelimiter

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Clever/leakybucket"
	"github.com/garyburd/redigo/redis"
	"github.com/pborman/uuid"
)

// The bucket logic below follows github.com/Clever/leakybucket/redis (v1.1.0),
// which cannot be given credentials, so every pooled connection here
// authenticates before it is used.

const redisTimeout = 5 * time.Second

type redisBucket struct {
	name                string
	capacity, remaining uint
	reset               time.Time
	rate                time.Duration
	pool                *redis.Pool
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

func (b *redisBucket) State() leakybucket.BucketState {
	return leakybucket.BucketState{Capacity: b.Capacity(), Remaining: b.Remaining(), Reset: b.Reset()}
}

func (b *redisBucket) updateOldReset() error {
	if b.reset.Unix() > time.Now().Unix() {
		return nil
	}

	conn := b.pool.Get()
	defer conn.Close()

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

	if count, err := redis.Uint64(conn.Do("GET", b.name)); err != nil {
		if err != redis.ErrNil {
			return b.State(), err
		}
		b.remaining = b.capacity
	} else {
		b.remaining = b.capacity - minUint(uint(count), b.capacity)
	}

	if amount > b.remaining {
		b.updateOldReset()
		return b.State(), leakybucket.ErrorFull
	}

	expiry := int(b.rate / time.Millisecond)

	count, err := redis.Uint64(conn.Do("INCRBY", b.name, amount))
	if err != nil {
		return b.State(), err
	} else if uint(count) == amount {
		if _, err := conn.Do("PEXPIRE", b.name, expiry); err != nil {
			return b.State(), err
		}
	}

	b.updateOldReset()

	b.remaining = b.capacity - minUint(uint(count), b.capacity)
	return b.State(), nil
}

type redisStorage struct {
	pool *redis.Pool
}

func (s *redisStorage) Create(name string, capacity uint, rate time.Duration) (leakybucket.Bucket, error) {
	conn := s.pool.Get()
	defer conn.Close()

	count, err := redis.Uint64(conn.Do("GET", name))
	if err != nil {
		if err != redis.ErrNil {
			return nil, err
		}
		return &redisBucket{
			name:      name,
			capacity:  capacity,
			remaining: capacity,
			reset:     time.Now().Add(rate),
			rate:      rate,
			pool:      s.pool,
		}, nil
	}
	ttl, err := redis.Int64(conn.Do("PTTL", name))
	if err != nil {
		return nil, err
	}
	return &redisBucket{
		name:      name,
		capacity:  capacity,
		remaining: capacity - minUint(capacity, uint(count)),
		reset:     time.Now().Add(time.Duration(ttl) * time.Millisecond),
		rate:      rate,
		pool:      s.pool,
	}, nil
}

func dialRedis(address string) (redis.Conn, error) {
	return redis.Dial("tcp", address,
		redis.DialConnectTimeout(redisTimeout),
		redis.DialReadTimeout(redisTimeout),
		redis.DialWriteTimeout(redisTimeout))
}

func dialAuthenticatedRedis(address, username, password string) (redis.Conn, error) {
	conn, err := dialRedis(address)
	if err != nil {
		return nil, err
	}
	if username != "" {
		_, err = conn.Do("AUTH", username, password)
	} else {
		_, err = conn.Do("AUTH", password)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("redis authentication failed: %s", err)
	}
	return conn, nil
}

// ensureRedisRejectsAnonymousWrites fails unless a client that never sends AUTH
// is refused a write. Sphinx's own credential is useless if the server still
// lets anyone who can reach it rewrite bucket counters.
func ensureRedisRejectsAnonymousWrites(address string) error {
	conn, err := dialRedis(address)
	if err != nil {
		return err
	}
	defer conn.Close()

	_, err = conn.Do("DEL", "sphinx-auth-probe-"+uuid.New())
	if err == nil {
		return errors.New("redis accepts writes from unauthenticated clients; " +
			"set requirepass or disable the default user so storage authentication is enforced")
	}
	if redisErr, ok := err.(redis.Error); ok {
		msg := string(redisErr)
		if strings.HasPrefix(msg, "NOAUTH") || strings.HasPrefix(msg, "NOPERM") {
			return nil
		}
	}
	return fmt.Errorf("could not verify that redis requires authentication: %s", err)
}

func newRedisStorage(address, username, password string) (*redisStorage, error) {
	if password == "" {
		return nil, errors.New("storage password must be set for Redis")
	}

	s := &redisStorage{
		pool: redis.NewPool(func() (redis.Conn, error) {
			return dialAuthenticatedRedis(address, username, password)
		}, 5),
	}

	conn := s.pool.Get()
	defer conn.Close()
	if _, err := conn.Do("PING"); err != nil {
		return nil, err
	}
	if err := ensureRedisRejectsAnonymousWrites(address); err != nil {
		return nil, err
	}
	return s, nil
}

func minUint(a, b uint) uint {
	if a < b {
		return a
	}
	return b
}
