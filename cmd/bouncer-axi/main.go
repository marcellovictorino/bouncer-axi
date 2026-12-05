// Command bouncer-axi is a secret broker for agents. Agents ask by program and
// arguments; the broker never returns a secret value.
package main

import (
	"io"
	"os"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }

// run keeps every message on stdout as the agent-facing CLI conventions (AXI)
// require; exit codes are 0 success, 1 error or refusal, 2 usage error.
func run(args []string, out io.Writer) int {
	return dispatch(args, out, os.Getenv, realEnv{})
}
