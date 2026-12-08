package tr_carrier

import (
	"bufio"
	"io"
	"strings"
	"testing"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/testutil"
	"github.com/shoenig/test/must"
)

func TestHasPasswordHash(t *testing.T) {
	password := &conf.Password{1, 2, 3}
	server := &Server{passwordHash: toTrojanPasswordHash(password)}
	hash := string(server.passwordHash[:])
	wrongHash := strings.Repeat("0", len(hash))

	tests := []struct {
		name  string
		input string
		// eof reports whether the input ends with EOF. If it is false, the
		// input stays open. Then a HasPasswordHash call that waits for more
		// bytes does not return.
		eof      bool
		expected bool
	}{
		{"password hash", hash + "\r\n", false, true},
		{"password hash and request", hash + "\r\n\x01", false, true},
		{"wrong password hash", wrongHash + "\r\n", false, false},
		{"short request with bare LF", "GET / HTTP/1.1\nHost: example.com\n\n", false, false},
		{"short request with CRLF", "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", false, false},
		{"password hash and bare LF", hash + "\n", false, false},
		{"password hash and CR without LF", hash + "\rX", false, false},
		{"long line without LF", strings.Repeat("a", 100), false, false},
		{"EOF before the password hash ends", hash[:10], true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pipeReader, pipeWriter := io.Pipe()
			defer func() {
				// Stop the write and the read if HasPasswordHash does not read all
				// the input or waits for more bytes.
				_ = pipeReader.Close()
				_ = pipeWriter.Close()
			}()
			go func() {
				_, _ = io.WriteString(pipeWriter, tt.input)
				if tt.eof {
					_ = pipeWriter.Close()
				}
			}()

			// The timeout fails the test if HasPasswordHash waits for more
			// bytes.
			ok, err := testutil.CallWithTimeout(t, func() (bool, error) {
				return server.HasPasswordHash(bufio.NewReader(pipeReader))
			})
			must.NoError(t, err)
			must.EqOp(t, tt.expected, ok)
		})
	}
}
