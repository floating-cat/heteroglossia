package errors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/mdobak/go-xerrors"
)

// New examples:
// New("access denied")
// New("access denied", ErrReadError)
var New = xerrors.New

// Newf examples:
// Newf("access denied: %v", "404")
// Newf("access denied: %v: %w", "404", ErrReadError)
var Newf = xerrors.Newf

func WithStack(err error) error {
	return xerrors.New(err)
}

func WithStack2[T any](t T, err error) (T, error) {
	return t, xerrors.New(err)
}

var Append = xerrors.Append

var Is = errors.Is

var As = errors.As

func IsIoEOF(err error) bool {
	return errors.Is(err, io.EOF)
}

func IsClosedOrCanceled(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) || errors.Is(err, context.Canceled)
}

func Print(w io.Writer, err error) {
	_, _ = xerrors.Fprint(w, err)
}

// PrintNoStack prints err to the standard error without stack traces.
func PrintNoStack(err error) {
	printNoStack(os.Stderr, err)
}

// printNoStack writes err and its wrapped errors to w, one message per line.
// It skips a wrapped error's message if the previous message already ends
// with it. This can happen when an error only adds a stack trace or uses %w
// instead of %.0w.
func printNoStack(w io.Writer, err error) {
	buf := &strings.Builder{}
	lastMsg := ""
	for ; err != nil; err = errors.Unwrap(err) {
		msg := err.Error()
		// "<a message>: %.0w" leaves a space after the colon, but the wrapped
		// error's message is printed on the next line.
		// Remove this unnecessary space after the colon.
		line := strings.TrimRight(msg, " ")
		if line == "" || strings.HasSuffix(lastMsg, msg) {
			continue
		}
		if lastMsg == "" {
			buf.WriteString("Error: ")
		}
		buf.WriteString(line + "\n")
		lastMsg = msg
	}

	if buf.Len() != 0 {
		_, _ = fmt.Fprint(w, buf.String())
	}
}
