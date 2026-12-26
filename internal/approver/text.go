package approver

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text is dialog text that cannot start a new line. Its only constructor, NewText,
// escapes backslashes, control characters, line and paragraph separators and
// invisible format characters (bidi overrides), so Describe can print a Text
// anywhere without the owner reading a line the caller forged.
type Text struct{ escaped string }

// NewText escapes s. Callers pass raw values; escaping twice would show doubled
// backslashes, so build a Text once, at the edge where the value enters the dialog.
func NewText(s string) Text {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[0])
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsControl(r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		s = s[size:]
	}
	return Text{b.String()}
}

func (t Text) String() string { return t.escaped }

// quoted wraps the text in double quotes, escaping any quote inside.
func (t Text) quoted() string {
	return `"` + strings.ReplaceAll(t.escaped, `"`, `\"`) + `"`
}

func (t Text) empty() bool { return t.escaped == "" }

func texts(ss []string) []Text {
	out := make([]Text, len(ss))
	for i, s := range ss {
		out[i] = NewText(s)
	}
	return out
}
