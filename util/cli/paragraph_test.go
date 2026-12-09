package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shoenig/test/must"
)

func TestPrintParagraph(t *testing.T) {
	word78 := strings.Repeat("a", 78)
	word100 := strings.Repeat("b", 100)
	// This line has 80 runes but 159 bytes, because "é" has 2 bytes in UTF-8.
	// Thus, printParagraph must count runes to keep it on one line.
	runes80 := strings.Repeat("é", 38) + " " + strings.Repeat("é", 41)
	tests := []struct {
		name      string
		sentences []string
		want      string
	}{
		{"empty", nil, "\n"},
		{"normalizes whitespace", []string{" One. \n Two.\t"}, "One. Two.\n"},
		{"fits 80 columns", []string{word78 + " c"}, word78 + " c\n"},
		{"wraps after 80 columns", []string{word78 + " cc"}, word78 + "\ncc\n"},
		{"counts runes", []string{runes80}, runes80 + "\n"},
		{"keeps a long word", []string{"x " + word100 + " y"}, "x\n" + word100 + "\ny\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			printParagraph(buf, test.sentences...)
			must.EqOp(t, test.want, buf.String())
		})
	}
}
