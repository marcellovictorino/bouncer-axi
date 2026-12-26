// Package approver turns an approval prompt into text and shows the native dialog.
package approver

import (
	"fmt"
	"strings"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
	"github.com/marcellovictorino/bouncer-axi/internal/dialogtext"
)

// Dialog is a prompt whose caller-influenced fields are dialogtext.Text, which only
// dialogtext.New can build. Describe takes only this type, so a Prompt field cannot
// reach the dialog without passing NewDialog. A plain string field added to Dialog
// would still compile; TestDescribeNoPromptFieldAddsALine fails when one is printed.
type Dialog struct {
	kind    string // use, grant, unlock: picks the heading, never printed
	class   dialogtext.Text
	detail  dialogtext.Text
	task    dialogtext.Text
	app     dialogtext.Text
	origin  dialogtext.Text
	program dialogtext.Text
	args    []dialogtext.Text
	dir     dialogtext.Text
	secrets []dialogtext.Text
}

// NewDialog escapes every field of p.
func NewDialog(p broker.Prompt) Dialog {
	return Dialog{
		kind:    p.Kind,
		class:   dialogtext.New(p.Class),
		detail:  dialogtext.New(p.Detail),
		task:    dialogtext.New(p.Task),
		app:     dialogtext.New(p.App),
		origin:  dialogtext.New(p.Origin),
		program: dialogtext.New(p.Program),
		args:    dialogtext.Texts(p.Args),
		dir:     dialogtext.New(p.Dir),
		secrets: dialogtext.Texts(p.Secrets),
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
	if !d.task.Empty() {
		fmt.Fprintf(&b, "Task: %s\n", d.task.Quoted())
	}
	if !d.app.Empty() {
		fmt.Fprintf(&b, "App: %s\n", d.app.Quoted())
	}
	if !d.origin.Empty() {
		fmt.Fprintf(&b, "Requested from: %s\n", d.origin.Quoted())
	}
	if !d.program.Empty() {
		fmt.Fprintf(&b, "Run: %s\n", d.program.Quoted())
		for _, a := range d.args {
			fmt.Fprintf(&b, "  %s\n", a.Quoted())
		}
	}
	if !d.dir.Empty() {
		fmt.Fprintf(&b, "Runs here in: %s\n", d.dir.Quoted())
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
