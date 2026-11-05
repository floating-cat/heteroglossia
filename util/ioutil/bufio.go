package ioutil

import (
	"bufio"
	"io"
	"sync"
)

var bufioReaderPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, BufSize) },
}

// GetBufioReader returns a pooled reader that reads from r. The caller must
// return it with PutBufioReader after use.
func GetBufioReader(r io.Reader) *bufio.Reader {
	bufReader := bufioReaderPool.Get().(*bufio.Reader)
	bufReader.Reset(r)
	return bufReader
}

// PutBufioReader returns bufReader to the pool. After this call, do not use
// bufReader or the bytes from BufferedBytes.
func PutBufioReader(bufReader *bufio.Reader) {
	// Remove the underlying reader, so that the pool does not keep a reference
	// to it.
	bufReader.Reset(nil)
	bufioReaderPool.Put(bufReader)
}

// BufferedBytes returns the bytes that r can read from its underlying buffer.
// The returned slice aliases the buffer of r, so the slice is valid only until
// r reads again or returns to the pool.
func BufferedBytes(r *bufio.Reader) []byte {
	// Peek cannot fail if it asks for no more than the buffered data.
	bs, _ := r.Peek(r.Buffered())
	return bs
}
