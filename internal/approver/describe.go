// Package approver turns an approval prompt into text and shows the native dialog.
package approver

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

// Describe is what the owner reads in the dialog: the task and the exact call, one
// argument per line, and never the agent's stated reason.
func Describe(p broker.Prompt) string {
	var b strings.Builder
	switch p.Kind {
	case "grant":
		fmt.Fprintf(&b, "Always allow: %s\n", p.Detail)
	case "unlock":
		fmt.Fprintf(&b, "%s\n", p.Detail)
	default:
		fmt.Fprintf(&b, "Allow this %s?\n", p.Class)
	}
	// Everything the caller controls is quoted on one line, so a newline in a task or
	// argument cannot add a forged line to the dialog.
	if p.Task != "" {
		fmt.Fprintf(&b, "Task: %s\n", strconv.Quote(p.Task))
	}
	if p.App != "" {
		fmt.Fprintf(&b, "App: %s\n", strconv.Quote(p.App))
	}
	if p.Origin != "" {
		fmt.Fprintf(&b, "Requested from: %s\n", strconv.Quote(p.Origin))
	}
	if p.Program != "" {
		fmt.Fprintf(&b, "Run: %s\n", strconv.Quote(p.Program))
		for _, a := range p.Args {
			fmt.Fprintf(&b, "  %s\n", strconv.Quote(a))
		}
	}
	if p.Dir != "" {
		fmt.Fprintf(&b, "Runs here in: %s\n", strconv.Quote(p.Dir))
	}
	if len(p.Secrets) > 0 {
		fmt.Fprintf(&b, "Secrets: %s", strings.Join(p.Secrets, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}
