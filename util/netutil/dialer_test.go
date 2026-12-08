package netutil

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/shoenig/test/must"
)

func TestPendingDialGivesResultToAllWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pendingDial := NewPendingDial[int]()
		dialErr := errors.New("dial error")
		type result struct {
			conn int
			err  error
		}
		results := make([]result, 3)
		var returned atomic.Int32
		var wg sync.WaitGroup
		for i := range results {
			wg.Go(func() {
				results[i].conn, results[i].err = pendingDial.Wait(t.Context())
				returned.Add(1)
			})
		}
		synctest.Wait()
		must.EqOp(t, 0, returned.Load())

		pendingDial.Finish(42, dialErr)
		wg.Wait()
		for _, r := range results {
			must.EqOp(t, 42, r.conn)
			must.ErrorIs(t, r.err, dialErr)
		}

		// A wait after Finish returns the result immediately.
		conn, err := pendingDial.Wait(t.Context())
		must.EqOp(t, 42, conn)
		must.ErrorIs(t, err, dialErr)
	})
}
