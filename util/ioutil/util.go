package ioutil

import (
	"io"
	"os"
	"path/filepath"

	"github.com/floating-cat/heteroglossia/util/errors"
)

const BufSize = 4096

// ReadFile adds the absolute path of the file to the error if an error occurs.
func ReadFile(filePath string) ([]byte, error) {
	fullPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	return errors.WithStack2(os.ReadFile(fullPath))
}

func Read1(r io.Reader) (byte, error) {
	var bs [1]byte
	_, err := io.ReadFull(r, bs[:])
	return bs[0], errors.WithStack(err)
}

func ReadN(r io.Reader, n int) ([]byte, error) {
	bs := make([]byte, n)
	return bs, ReadFull(r, bs)
}

// ReadOnceExpectFull reads buf with a single Read call and fails if fewer than
// len(buf) bytes arrive. To process the salt and the fixed-length header,
// servers and clients MUST make exactly one read call.
// https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/main/2022-1-shadowsocks-2022-edition.md#313-detection-prevention
func ReadOnceExpectFull(r io.Reader, buf []byte) error {
	count, err := r.Read(buf)
	if err == nil && count < len(buf) {
		return errors.Newf("expect %v byte(s) in one read call, but got %v: %w",
			len(buf), count, io.ErrUnexpectedEOF)
	}
	return errors.WithStack(err)
}

func ReadFull(r io.Reader, buf []byte) error {
	_, err := io.ReadFull(r, buf)
	return errors.WithStack(err)
}

func ReadByUint8(r io.Reader) ([]byte, error) {
	n, err := Read1(r)
	if err != nil {
		return nil, err
	}
	return ReadN(r, int(n))
}

func ReadStringByUint8(r io.Reader) (string, error) {
	bs, err := ReadByUint8(r)
	return string(bs), err
}

func Pipe(a, b io.ReadWriteCloser) error {
	done := make(chan error, 2)
	cp := func(dst, src io.ReadWriteCloser) {
		_, err := io.Copy(dst, src)
		_ = CloseWrite(dst)
		done <- err
	}

	go cp(a, b)
	go cp(b, a)
	err1 := <-done
	err2 := <-done
	_ = a.Close()
	_ = b.Close()
	if errors.IsIoEOF(err1) {
		err1 = nil
	}
	if errors.IsIoEOF(err2) {
		err2 = nil
	}
	// Do not wrap errors with stack traces in this hot path, so that there are
	// fewer allocations.
	return errors.Append(err1, err2)
}
