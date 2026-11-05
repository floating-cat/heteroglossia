package ss_carrier

import (
	"sync"
	"time"
)

// Servers MUST store all incoming salts for 60 seconds.
// When a new TCP session is established, the first received message
// is decrypted and its timestamp MUST be checked against system time.
// If the time difference is within 30 seconds, then the salt is checked
// against all stored salts. If no repeated salt is discovered, then the
// salt is added to the pool and the session is successfully established.
// https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md
type saltPool[T comparable] struct {
	pool        map[T]time.Time
	lastCleaned time.Time
	mutex       sync.Mutex
}

func newSaltPool[T comparable]() *saltPool[T] {
	return &saltPool[T]{pool: make(map[T]time.Time), lastCleaned: time.Now()}
}

const retainDuration = 60 * time.Second

// addIfAbsent atomically checks if the pool saw salt within retainDuration. If
// not, it records salt. It returns true if the salt is new, which means that
// there is no replay. It returns false if the salt is already in the pool,
// which means that there is a replay.
//
// addIfAbsent does the check and the insert under a single lock acquisition.
// Thus, two concurrent sessions with the same salt cannot both see it as new
// before one of them records it. That time-of-check to time-of-use race would
// defeat the replay protection.
func (p *saltPool[T]) addIfAbsent(salt T) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	now := time.Now()
	if now.Sub(p.lastCleaned) > retainDuration {
		for oldSalt, addedTime := range p.pool {
			if now.Sub(addedTime) > retainDuration {
				delete(p.pool, oldSalt)
			}
		}
		p.lastCleaned = now
	}
	_, ok := p.pool[salt]
	if ok {
		return false
	}
	p.pool[salt] = now
	return true
}
