package ss_carrier

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/shoenig/test/must"
)

func TestValidateUnixTimeInRange(t *testing.T) {
	now := time.Now().Unix()
	// The function reads the clock again. Thus, use values with a margin of
	// one second from the limit of 30 seconds.
	for _, diff := range []int64{0, 29, -29} {
		must.NoError(t, validateUnixTimeInRange(unixTimeBytes(now+diff)), must.Sprintf("diff: %v", diff))
	}
	for _, diff := range []int64{31, -31} {
		must.Error(t, validateUnixTimeInRange(unixTimeBytes(now+diff)), must.Sprintf("diff: %v", diff))
	}
}

func unixTimeBytes(unixTime int64) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(unixTime))
}

func TestWeightedIntN(t *testing.T) {
	for _, n := range []int{1, 2, 5} {
		pick := weightedIntN(n)
		for range 1000 {
			must.Between(t, 0, pick(), n-1)
		}
	}
}
