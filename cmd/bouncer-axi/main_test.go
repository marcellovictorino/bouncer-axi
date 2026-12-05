package main

import (
	"bytes"
	"strings"
	"testing"
)

// Plan section 8 (AXI): no-argument home view, fast --version, unknown input
// fails by name with exit code 2 and the error on stdout.
func TestRun(t *testing.T) {
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"home view", nil, 0, "bouncer-axi:"},
		{"version", []string{"--version"}, 0, "dev"},
		{"unknown flag named", []string{"--nope"}, 2, `"--nope"`},
	}
	for _, c := range cases {
		var out bytes.Buffer
		if got := run(c.args, &out); got != c.code {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.code)
		}
		if !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: output %q lacks %q", c.name, out.String(), c.want)
		}
	}
}
