package ioutil

import (
	"io"
	"strings"
	"testing"

	"github.com/shoenig/test/must"
)

func TestBufferedBytes(t *testing.T) {
	bufReader := GetBufioReader(strings.NewReader("hello world"))
	defer PutBufioReader(bufReader)

	_, err := bufReader.Peek(5)
	must.NoError(t, err)
	must.EqOp(t, "hello world", string(BufferedBytes(bufReader)))
}

func TestBufioReaderPoolResetsReader(t *testing.T) {
	bufReader := GetBufioReader(strings.NewReader("first"))
	_, err := bufReader.Peek(1)
	must.NoError(t, err)
	PutBufioReader(bufReader)

	bufReader = GetBufioReader(strings.NewReader("second"))
	defer PutBufioReader(bufReader)
	bs, err := io.ReadAll(bufReader)
	must.NoError(t, err)
	must.EqOp(t, "second", string(bs))
}
