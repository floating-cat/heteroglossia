package randutil

import "crypto/rand"

func Bytes(n int) []byte {
	bs := make([]byte, n)
	n, _ = rand.Read(bs)
	return bs
}

func Fill(bs []byte) int {
	n, _ := rand.Read(bs)
	return n
}
