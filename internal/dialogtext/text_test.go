package dialogtext

import "testing"

// A caller-controlled character that could break or reorder a dialog line, or hide
// in it, reaches the dialog as a visible escape, never dropped and never raw.
func TestNewShowsUnsafeCharactersAsEscapes(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb":        `a\nb`,
		"a\rb":        `a\rb`,
		"a\tb":        `a\tb`,
		"a\x00b":      `a\x00b`,
		"a\xffb":      `a\xffb`,
		"a\\b":        `a\\b`,
		"a\u0085b":    `a\u0085b`,
		"a\u00a0b":    `a\u00a0b`,
		"a\u2028b":    `a\u2028b`,
		"a\u2029b":    `a\u2029b`,
		"a\u202eb":    `a\u202eb`,
		"a\u3000b":    `a\u3000b`,
		"a\ue000b":    `a\ue000b`,
		"a\U000e0041": `a\U000e0041`,
		`say "hi"`:    `say "hi"`,
		"plain é 日本":  "plain é 日本",
	} {
		if got := New(in).String(); got != want {
			t.Errorf("New(%q) = %q, want %q", in, got, want)
		}
	}
}
