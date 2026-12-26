// Package approver turns an approval prompt into text and shows the native dialog.
package approver

import (
	"fmt"
	"strings"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

// Dialog is a prompt whose every caller-influenced field is a Text. Describe takes
// only this type, so a field added to broker.Prompt cannot reach the dialog raw: it
// must be wrapped in NewText here, or it does not compile into Describe.
type Dialog struct {
	kind    string // use, grant, unlock: picks the heading, never printed
	class   Text
	detail  Text
	task    Text
	app     Text
	origin  Text
	program Text
	args    []Text
	dir     Text
	secrets []Text
}

// NewDialog escapes every field of p.
func NewDialog(p broker.Prompt) Dialog {
	return Dialog{
		kind:    p.Kind,
		class:   NewText(p.Class),
		detail:  NewText(p.Detail),
		task:    NewText(p.Task),
		app:     NewText(p.App),
		origin:  NewText(p.Origin),
		program: NewText(p.Program),
		args:    texts(p.Args),
		dir:     NewText(p.Dir),
		secrets: texts(p.Secrets),
	}
}

// Describe is what the owner reads in the dialog: the task and the exact call, one
// argument per line, and never the agent's stated reason.
func Describe(d Dialog) string {
	var b strings.Builder
	switch d.kind {
	case "grant":
		fmt.Fprintf(&b, "Always allow: %s\n", d.detail)
	case "unlock":
		fmt.Fprintf(&b, "%s\n", d.detail)
	default:
		fmt.Fprintf(&b, "Allow this %s?\n", d.class)
	}
	if !d.task.empty() {
		fmt.Fprintf(&b, "Task: %s\n", d.task.quoted())
	}
	if !d.app.empty() {
		fmt.Fprintf(&b, "App: %s\n", d.app.quoted())
	}
	if !d.origin.empty() {
		fmt.Fprintf(&b, "Requested from: %s\n", d.origin.quoted())
	}
	if !d.program.empty() {
		fmt.Fprintf(&b, "Run: %s\n", d.program.quoted())
		for _, a := range d.args {
			fmt.Fprintf(&b, "  %s\n", a.quoted())
		}
	}
	if !d.dir.empty() {
		fmt.Fprintf(&b, "Runs here in: %s\n", d.dir.quoted())
	}
	if len(d.secrets) > 0 {
		names := make([]string, len(d.secrets))
		for i, s := range d.secrets {
			names[i] = s.String()
		}
		fmt.Fprintf(&b, "Secrets: %s", strings.Join(names, ", "))
	}
	return strings.TrimRight(b.String(), "\n")
}
