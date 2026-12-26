// Package dialogtext holds text that is safe to print in the approval dialog.
package dialogtext

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Text cannot start a new dialog line. Its only constructor, New, escapes every
// character strconv.Quote would, so a value built elsewhere cannot be printed raw:
// the field is unexported and other packages cannot write Text{s}.
type Text struct{ escaped string }

// New escapes s. Pass the raw value once; escaping twice shows doubled backslashes.
// A double quote stays as it is, so Quoted is the one place that escapes it.
func New(s string) Text {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"' || r == '\'':
			b.WriteRune(r)
		default:
			// QuoteRune escapes exactly what is not strconv.IsPrint: control, separator,
			// format, private-use and unassigned characters, with \U above U+FFFF.
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		}
		s = s[size:]
	}
	return Text{b.String()}
}

// Texts escapes each string.
func Texts(ss []string) []Text {
	out := make([]Text, len(ss))
	for i, s := range ss {
		out[i] = New(s)
	}
	return out
}

func (t Text) String() string { return t.escaped }

// Empty reports whether there is nothing to print.
func (t Text) Empty() bool { return t.escaped == "" }

// Quoted wraps the text in double quotes, escaping any quote inside.
func (t Text) Quoted() string {
	return `"` + strings.ReplaceAll(t.escaped, `"`, `\"`) + `"`
}
