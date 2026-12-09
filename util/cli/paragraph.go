package cli

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// paragraphWidth lets a paragraph fit in a terminal of the usual width.
const paragraphWidth = 80

// printParagraph joins the sentences and wraps them at paragraphWidth. It
// counts runes, not bytes, because non-ASCII text must wrap at the correct
// column. It does not split a word that is longer than paragraphWidth, because
// a split path or URL is hard to copy.
func printParagraph(w io.Writer, sentences ...string) {
	var line string
	for word := range strings.FieldsSeq(strings.Join(sentences, " ")) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > paragraphWidth:
			_, _ = fmt.Fprintln(w, line)
			line = word
		default:
			line += " " + word
		}
	}
	_, _ = fmt.Fprintln(w, line)
}
