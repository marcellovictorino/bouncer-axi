// Command bouncer-axi is a secret broker for agents; this slice ships only the
// home view and version so the release pipeline has something to build.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

const home = `bouncer-axi: gives agents secrets without showing them
status: not yet implemented (slice B0, repository and releases only)
commands: none yet
`

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }

// run keeps errors on stdout as the AXI principles require; exit codes are
// 0 success, 1 error, 2 usage error.
func run(args []string, stdout io.Writer) int {
	switch {
	case len(args) == 0:
		_, _ = fmt.Fprint(stdout, home)
		return 0
	case len(args) == 1 && args[0] == "--version":
		_, _ = fmt.Fprintln(stdout, version)
		return 0
	default:
		bad := args[0]
		if args[0] == "--version" {
			bad = args[1]
		}
		_, _ = fmt.Fprintf(stdout, "error: unknown argument %q\nvalid: --version (no arguments shows the home view)\n", bad)
		return 2
	}
}
