package errors

import (
	"errors"
	"strings"
	"testing"

	"github.com/shoenig/test/must"
)

func TestPrintNoStack(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected string
	}{
		{
			"one line per wrapped error",
			Newf("fail to parse %v: %.0w", "a.json", WithStack(New("invalid port"))),
			"Error: fail to parse a.json:\ninvalid port\n",
		},
		{
			"wrapped message already printed",
			WithStack(Newf("fail to parse %v: %w", "a.json", WithStack(New("invalid port")))),
			"Error: fail to parse a.json: invalid port\n",
		},
		{
			"no stack trace",
			errors.New("invalid port"),
			"Error: invalid port\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			printNoStack(&b, tt.err)
			must.EqOp(t, tt.expected, b.String())
		})
	}
}
