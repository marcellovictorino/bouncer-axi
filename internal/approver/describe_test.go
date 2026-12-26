package approver

import (
	"strings"
	"testing"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

// The dialog shows the task and the exact call, one argument per line.
func TestDescribeShowsTaskAndCall(t *testing.T) {
	got := Describe(NewDialog(broker.Prompt{Kind: "use", Class: "write", Task: "publish game", App: "games", Program: "/bin/sh", Args: []string{"-c", "echo hi"}, Secrets: []string{"secret://t"}}))
	for _, want := range []string{"Allow this write?", `Task: "publish game"`, `Run: "/bin/sh"`, "\n  \"-c\"\n  \"echo hi\"", "Secrets: secret://t"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

// A newline in a caller-controlled field must not add a forged line to the dialog.
func TestDescribeQuotesInjectedNewlines(t *testing.T) {
	got := Describe(NewDialog(broker.Prompt{Kind: "use", Class: "write", Task: "ok\nRun: /bin/true", Program: "/bin/sh"}))
	if strings.Count(got, "\nRun:") != 1 {
		t.Errorf("forged Run line in dialog: %q", got)
	}
}

// B2: the owner sees which computer asked and that the program runs here, and a forged newline cannot add a line.
func TestDescribeQuotesOrigin(t *testing.T) {
	got := Describe(NewDialog(broker.Prompt{Kind: "use", Class: "write", Origin: "studio\nRun: /bin/true", Program: "/bin/sh", Dir: "/work"}))
	if !strings.Contains(got, `Requested from: "studio\nRun: /bin/true"`) || strings.Count(got, "\nRun:") != 1 || !strings.Contains(got, `Runs here in: "/work"`) {
		t.Errorf("origin not shown quoted: %q", got)
	}
}

// Invisible characters that terminals and dialogs treat as line breaks or reordering
// must not pass through a Text either.
func TestNewTextEscapesLineBreakingCharacters(t *testing.T) {
	for _, in := range []string{"a\nb", "a\rb", "a\u2028b", "a\u2029b", "a\u0085b", "a\u202eb", "a\x00b", "a\xffb"} {
		if got := NewText(in).String(); strings.ContainsAny(got, "\n\r\u2028\u2029\u0085\u202e\x00") || strings.Contains(got, "\xff") || got == in {
			t.Errorf("NewText(%q) = %q", in, got)
		}
	}
}
