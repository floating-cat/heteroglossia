package ioutil

import (
	"bufio"
	"io"
	"sync"
)

var bufioReaderPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, BufSize) },
}

// GetBufioReader returns a pooled reader that reads from r. Return it with
// PutBufioReader when done.
func GetBufioReader(r io.Reader) *bufio.Reader {
	bufReader := bufioReaderPool.Get().(*bufio.Reader)
	bufReader.Reset(r)
	return bufReader
}

// PutBufioReader returns bufReader to the pool. Neither bufReader nor the bytes
// from BufferedBytes may be used afterward.
func PutBufioReader(bufReader *bufio.Reader) {
	// Drop the underlying reader so the pool doesn't keep it alive.
	bufReader.Reset(nil)
	bufioReaderPool.Put(bufReader)
}

// BufferedBytes returns the bytes that can be read from r's underlying buffer.
// The returned slice aliases r's buffer, so it is valid only until r reads
// again or goes back to the pool.
func BufferedBytes(r *bufio.Reader) []byte {
	// Peek can't fail when it asks for no more than the buffered data.
	bs, _ := r.Peek(r.Buffered())
	return bs
}
