package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

type fakeEnv struct {
	sockets []string
	stdin   string
	err     error
	calls   []broker.Request
	resp    broker.Response
}

func (f *fakeEnv) Call(s string, r broker.Request, _ time.Duration) (broker.Response, error) {
	f.sockets = append(f.sockets, s)
	if f.err != nil {
		return broker.Response{}, f.err
	}
	f.calls = append(f.calls, r)
	return f.resp, nil
}
func (f *fakeEnv) Serve(string, io.Writer) int { return 0 }
func (f *fakeEnv) PID() (int, int)             { return 10, 1 }
func (f *fakeEnv) Host() string                { return "second-mac" }
func (f *fakeEnv) Stdin() io.Reader            { return strings.NewReader(f.stdin) }

func do(f *fakeEnv, args ...string) (int, string) {
	var out bytes.Buffer
	getenv := func(k string) string {
		return map[string]string{"BOUNCER_HOME": "/nonexistent", "BOUNCER_SESSION": "s1", "BOUNCER_APP": "games", "BOUNCER_TASK": "publish"}[k]
	}
	return dispatch(args, &out, getenv, f), out.String()
}

// AXI: unknown flags fail by name, with the valid flags, before any broker call.
func TestUnknownFlagFailsBeforeBroker(t *testing.T) {
	f := &fakeEnv{}
	code, out := do(f, "run", "--reasn", "x", "--", "/bin/echo")
	if code != 2 || !strings.Contains(out, `"--reasn"`) || !strings.Contains(out, "--reason") || len(f.calls) != 0 {
		t.Fatalf("code=%d calls=%d out=%q", code, len(f.calls), out)
	}
}

// Control: every run needs a reason, and the call is sent with the launcher's identity.
func TestRunRequiresReasonAndSendsIdentity(t *testing.T) {
	f := &fakeEnv{resp: broker.Response{Status: broker.StatusPending, ID: "abc", Next: "bouncer-axi wait abc"}}
	if code, out := do(f, "run", "--", "/bin/echo"); code != 2 || !strings.Contains(out, "--reason") {
		t.Fatalf("code=%d %q", code, out)
	}
	code, out := do(f, "run", "--reason", "why", "--", "/bin/echo", "hi")
	r := f.calls[0]
	if code != 0 || r.Session != "s1" || r.App != "games" || r.Task != "publish" || r.Program != "/bin/echo" || len(r.Args) != 1 || r.Reason != "why" {
		t.Fatalf("code=%d req=%+v", code, r)
	}
	if !strings.Contains(out, "status: pending") || !strings.Contains(out, "id: abc") {
		t.Errorf("out=%q", out)
	}
}

// Refusals exit 1 and name their cause and next step.
func TestRefusalExitsOneWithCauseAndNext(t *testing.T) {
	f := &fakeEnv{resp: broker.Response{Status: broker.StatusRefused, Exit: 1, Cause: "outside any rule", Next: "ask the owner"}}
	code, out := do(f, "run", "--reason", "x", "--", "/bin/echo")
	if code != 1 || !strings.Contains(out, "cause: outside any rule") || !strings.Contains(out, "next: ask the owner") {
		t.Fatalf("code=%d %q", code, out)
	}
}

// Repeat-safe: a successful revoke of nothing is still exit 0, with a definite count.
func TestRevokeReportsDefiniteCount(t *testing.T) {
	f := &fakeEnv{resp: broker.Response{Status: broker.StatusDone, Data: map[string]string{"removed": "0"}}}
	code, out := do(f, "revoke", "--app", "games", "--rule", "publish")
	if code != 0 || !strings.Contains(out, "removed: 0") {
		t.Fatalf("code=%d %q", code, out)
	}
}

// Command output reaches the agent indented under output, with the command's exit status.
func TestRunOutputAndExitStatus(t *testing.T) {
	f := &fakeEnv{resp: broker.Response{Status: broker.StatusDone, Exit: 3, Output: "a\nb\n"}}
	code, out := do(f, "run", "--reason", "x", "--", "/bin/echo")
	if code != 1 || !strings.Contains(out, "exit: 3") || !strings.Contains(out, "  a\n  b\n") {
		t.Fatalf("code=%d %q", code, out)
	}
}

// B2: BOUNCER_SOCKET points the command at a forwarded socket, and the request names
// this computer so the owner's dialog can show where it came from.
func TestForwardedSocketAndOrigin(t *testing.T) {
	f := &fakeEnv{resp: broker.Response{Status: broker.StatusDone}}
	getenv := func(k string) string {
		return map[string]string{"BOUNCER_SOCKET": "/tmp/fwd.sock", "BOUNCER_HOME": "/nonexistent", "SSH_CONNECTION": "10.0.0.7 51234 10.0.0.2 22"}[k]
	}
	var out bytes.Buffer
	if code := dispatch([]string{"status"}, &out, getenv, f); code != 0 {
		t.Fatalf("code=%d %q", code, out.String())
	}
	if f.sockets[0] != "/tmp/fwd.sock" || f.calls[0].Origin != "second-mac" || f.calls[0].SSHConn != "10.0.0.7 51234 10.0.0.2 22" {
		t.Errorf("socket=%q origin=%q", f.sockets[0], f.calls[0].Origin)
	}
}
