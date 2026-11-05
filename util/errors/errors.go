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

// printNoStack writes err and its wrapped errors to w, with one message on each
// line. It skips the message of a wrapped error if the previous message already
// ends with it. This can occur if an error only adds a stack trace, or if it
// uses %w instead of %.0w.
func printNoStack(w io.Writer, err error) {
	buf := &strings.Builder{}
	lastMsg := ""
	for ; err != nil; err = errors.Unwrap(err) {
		msg := err.Error()
		// "<a message>: %.0w" leaves a space after the colon. But printNoStack
		// prints the message of the wrapped error on the next line, so remove
		// this unnecessary space.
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
