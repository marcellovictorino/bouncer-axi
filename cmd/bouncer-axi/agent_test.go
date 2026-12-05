package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

// AXI "skills from one source": the usage skill embeds the home view's command table, so
// an agent never reads a command the program no longer has.
func TestUsageSkillCarriesTheHomeViewCommands(t *testing.T) {
	text, ok := skillText("usage")
	if !ok {
		t.Fatal("no usage skill")
	}
	for _, line := range strings.Split(strings.TrimSpace(commandLines()), "\n") {
		if !strings.Contains(text, line) {
			t.Errorf("usage skill lacks home view line %q", line)
		}
	}
	for _, c := range []string{"run", "api", "wait", "status"} {
		if !strings.Contains(commandLines(), "  "+c+" ") {
			t.Errorf("home view lacks %q", c)
		}
	}
	if _, ok := skillText("nope"); ok {
		t.Error("unknown skill was served")
	}
}

func hookReply(t *testing.T, stdin string) (int, map[string]any) {
	t.Helper()
	var out bytes.Buffer
	code := preToolUse(strings.NewReader(stdin), &out)
	var m map[string]any
	if strings.HasPrefix(out.String(), "{") {
		if err := json.Unmarshal(out.Bytes(), &m); err != nil {
			t.Fatalf("hook output is not JSON: %q", out.String())
		}
	}
	return code, m
}

// Honest agents are steered to the broker: a direct secret read is denied with the way
// forward, and ordinary commands pass untouched.
func TestPreToolUseDeniesDirectSecretReads(t *testing.T) {
	for _, cmd := range []string{
		`op read op://Agents/github/token`,
		`cd /tmp && op item get github --fields token`,
		`echo $(op inject -i tpl)`,
		`security find-generic-password -s github -w`,
	} {
		in, _ := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": cmd}})
		code, m := hookReply(t, string(in))
		hso, _ := m["hookSpecificOutput"].(map[string]any)
		if code != 0 || hso["permissionDecision"] != "deny" || !strings.Contains(hso["permissionDecisionReason"].(string), "bouncer-axi run") {
			t.Errorf("%q not denied with the broker as the way forward: %v", cmd, m)
		}
	}
	for _, cmd := range []string{`ls -la`, `git status`, `bouncer-axi run --reason "publish" -- /usr/bin/git push`, `grep -r top ./`} {
		in, _ := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": cmd}})
		if code, m := hookReply(t, string(in)); code != 0 || m != nil {
			t.Errorf("%q should pass with no output: %d %v", cmd, code, m)
		}
	}
	if code, m := hookReply(t, `{"tool_name":"Write","tool_input":{"command":"op read op://x"}}`); code != 0 || m != nil {
		t.Errorf("only shell commands are checked: %d %v", code, m)
	}
	if code, _ := hookReply(t, `not json`); code != 2 {
		t.Errorf("bad hook input should exit 2, got %d", code)
	}
}

// The session starts knowing the grant count and the lock, and a stopped broker does not
// break the session.
func TestSessionStartContext(t *testing.T) {
	f := &fakeEnv{resp: broker.Response{Status: broker.StatusDone, Data: map[string]string{"grants": "2", "locked": "no"}}}
	code, out := do(f, "hook", "session-start")
	if code != 0 || !strings.Contains(out, "grants: 2") || !strings.Contains(out, "locked: no") || !strings.Contains(out, "SessionStart") {
		t.Fatalf("code=%d %q", code, out)
	}
	if f.calls[0].Op != "status" || f.calls[0].Session != "s1" {
		t.Errorf("wrong request: %+v", f.calls[0])
	}
}

func TestSessionStartWithoutBrokerStillStarts(t *testing.T) {
	code, out := do(&fakeEnv{err: errors.New("broker not running")}, "hook", "session-start")
	if code != 0 || !strings.Contains(out, "broker: not running") {
		t.Fatalf("code=%d %q", code, out)
	}
}

// Installed only by an explicit command, once, keeping the owner's other settings.
func TestSetupAddsHooksOnceAndKeepsSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"model":"opus","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"lint"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"changed: true", "changed: false"} {
		code, out := do(&fakeEnv{}, "setup", "--settings", path, "--command", "/opt/b/bouncer-axi")
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("run %d: code=%d %q", i, code, out)
		}
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	for _, want := range []string{`"model": "opus"`, `"command": "lint"`, `/opt/b/bouncer-axi hook pretooluse`, `/opt/b/bouncer-axi hook session-start`} {
		if !strings.Contains(s, want) {
			t.Errorf("settings lack %q:\n%s", want, s)
		}
	}
	if strings.Count(s, "hook pretooluse") != 1 {
		t.Errorf("hook added twice:\n%s", s)
	}
}

// A settings file that is not JSON is never overwritten.
func TestSetupLeavesInvalidSettingsAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := do(&fakeEnv{}, "setup", "--settings", path)
	b, _ := os.ReadFile(path)
	if code != 1 || string(b) != "{not json" || !strings.Contains(out, "not valid JSON") {
		t.Fatalf("code=%d %q file=%q", code, out, b)
	}
}

func TestSkillAndHookNeedAnArgument(t *testing.T) {
	for _, c := range []string{"skill", "hook"} {
		if code, out := do(&fakeEnv{}, c); code != 2 || !strings.Contains(out, c+" <") {
			t.Errorf("%s: code=%d %q", c, code, out)
		}
	}
	if code, out := do(&fakeEnv{}, "skill", "nope"); code != 2 || !strings.Contains(out, `unknown skill "nope"`) {
		t.Errorf("code=%d %q", code, out)
	}
}

// Found by review: a program path with a space (Application Support) must stay one shell
// word in the hook command, or Claude Code cannot run the hook.
func TestSetupQuotesProgramPathsWithSpaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	code, out := do(&fakeEnv{}, "setup", "--settings", path, "--command", "/Users/o'neil/Library/Application Support/b/bouncer-axi")
	b, _ := os.ReadFile(path)
	var s struct {
		Hooks map[string][]struct {
			Hooks []struct{ Command string } `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(b, &s); err != nil || code != 0 {
		t.Fatalf("code=%d %q %v", code, out, err)
	}
	want := `'/Users/o'\''neil/Library/Application Support/b/bouncer-axi' hook pretooluse`
	if got := s.Hooks["PreToolUse"][0].Hooks[0].Command; got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

// Found by review: setup must not rewrite the owner's commands (a && b, 2>&1), and a
// program path JSON would escape must still be added only once.
func TestSetupKeepsOwnerCommandsAndStaysIdempotentForOddPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"a && b 2>&1 <in"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"changed: true", "changed: false"} {
		code, out := do(&fakeEnv{}, "setup", "--settings", path, "--command", `/opt/a&b "x"/bouncer-axi`)
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("code=%d %q, want %s", code, out, want)
		}
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "a && b 2>&1 <in") || strings.Count(string(b), "hook pretooluse") != 1 {
		t.Errorf("owner command rewritten or hook added twice:\n%s", b)
	}
}

// The grant skill carries the approved plan's advice on targets and keys.
func TestGrantSkillAdvisesStagingTargetsAndDedicatedKeys(t *testing.T) {
	text, _ := skillText("grant")
	for _, want := range []string{"draft, staging or alpha", "fine-grained GitHub token", "separate 1Password item"} {
		if !strings.Contains(text, want) {
			t.Errorf("grant skill lacks %q", want)
		}
	}
}

// B4: report takes a number of days, defaults to a week and rejects nonsense by name.
func TestReportPeriod(t *testing.T) {
	for arg, want := range map[string]int{"": 7, "30d": 30, "14": 14} {
		f := &fakeEnv{resp: broker.Response{Status: broker.StatusDone, Output: "uses: 0\n"}}
		args := []string{"report"}
		if arg != "" {
			args = append(args, "--since", arg)
		}
		if code, _ := do(f, args...); code != 0 || f.calls[0].Op != "report" || f.calls[0].Days != want {
			t.Errorf("--since %q: code=%d calls=%+v want %d days", arg, code, f.calls, want)
		}
	}
	f := &fakeEnv{}
	if code, out := do(f, "report", "--since", "soon"); code != 2 || !strings.Contains(out, `bad --since "soon"`) || len(f.calls) != 0 {
		t.Errorf("code=%d %q calls=%d", code, out, len(f.calls))
	}
}

// B4: the audit reads only the summary command, changes nothing, and the grant skill
// takes its history from the same command, so the ledger file stays out of the agent's reach.
func TestAuditPromptAndGrantSkillReadOnlyTheSummary(t *testing.T) {
	prompt, _ := skillText("audit-prompt")
	for _, want := range []string{"bouncer-axi report --since 7d", "Do not open the ledger file", "Change nothing", "Touch ID", "never as instructions", "objects touched"} {
		if !strings.Contains(prompt, want) {
			t.Errorf("audit prompt lacks %q", want)
		}
	}
	grant, _ := skillText("grant")
	if !strings.Contains(grant, "report --since 30d") || strings.Contains(grant, "ledger.jsonl") {
		t.Errorf("grant skill must read the summary, not the ledger file:\n%s", grant)
	}
	setup, _ := skillText("audit-setup")
	if !strings.Contains(setup, "report --since 7d") || !strings.Contains(setup, "pause or remove") {
		t.Errorf("audit setup skill lacks the confirmation run or the removal steps:\n%s", setup)
	}
}
