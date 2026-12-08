package ss_carrier

import (
	"testing"
	"time"

	"github.com/shoenig/test/must"
)

func TestSaltPoolAddIfAbsent(t *testing.T) {
	pool := newSaltPool[string]()
	must.True(t, pool.addIfAbsent("salt1"))
	must.False(t, pool.addIfAbsent("salt1"))
	must.True(t, pool.addIfAbsent("salt2"))
}

func TestSaltPoolRemovesExpiredSalts(t *testing.T) {
	pool := newSaltPool[string]()
	must.True(t, pool.addIfAbsent("old"))
	must.True(t, pool.addIfAbsent("new"))
	// Make "old" and the last clean older than retainDuration.
	past := time.Now().Add(-retainDuration - time.Second)
	pool.pool["old"] = past
	pool.lastCleaned = past

	must.True(t, pool.addIfAbsent("old"))
	must.False(t, pool.addIfAbsent("new"))
	must.MapLen(t, 2, pool.pool)
}
