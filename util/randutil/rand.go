package randutil

import "crypto/rand"

func Bytes(n int) []byte {
	bs := make([]byte, n)
	_, _ = rand.Read(bs)
	return bs
}

func Read(bs []byte) {
	_, _ = rand.Read(bs)
}
