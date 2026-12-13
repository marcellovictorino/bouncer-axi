package broker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marcellovictorino/bouncer-axi/internal/policy"
	"github.com/marcellovictorino/bouncer-axi/internal/store"
)

const secret = "s3cr3t-value-123"

type fakeStore map[string]string

func (f fakeStore) Resolve(_ context.Context, ref string) (string, error) {
	if v, ok := f[ref]; ok {
		return v, nil
	}
	return "", store.ErrMissing
}
func (f fakeStore) Exists(_ context.Context, ref string) (bool, error) {
	_, ok := f[ref]
	return ok, nil
}

// scripted answers prompts in order and records what the owner was shown.
type scripted struct {
	mu      sync.Mutex
	answers []bool
	hang    bool
	shown   []Prompt
}

func (s *scripted) Approve(ctx context.Context, p Prompt) (string, bool, error) {
	s.mu.Lock()
	s.shown = append(s.shown, p)
	hang := s.hang
	var ok bool
	if len(s.answers) > 0 {
		ok, s.answers = s.answers[0], s.answers[1:]
	}
	s.mu.Unlock()
	if hang {
		<-ctx.Done()
		return "", false, ctx.Err()
	}
	return "touchid", ok, nil
}

func (s *scripted) prompts() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.shown) }

func sh(script string) []string { return []string{"-c", script} }

// shortSecret is under mask.MinLen bytes, so masking cannot hide it.
const shortSecret = "q7#"

func newServer(t *testing.T, ap *scripted, now func() time.Time) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	publishDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rules := &policy.Rules{
		Rules: []policy.Rule{
			{Name: "echo-read", Program: "/bin/sh", Args: sh(`echo "token=$TOKEN"`), Env: map[string]string{"TOKEN": "secret://t"}, Class: policy.Read},
			{Name: "b64-read", Program: "/bin/sh", Args: sh(`printf %s "$TOKEN" | base64`), Env: map[string]string{"TOKEN": "secret://t"}, Class: policy.Read},
			{Name: "rev-read", Program: "/bin/sh", Args: sh(`printf %s "$TOKEN" | rev`), Env: map[string]string{"TOKEN": "secret://t"}, Class: policy.Read},
			{Name: "publish", Program: "/bin/sh", Args: sh(`echo published`), Env: map[string]string{"TOKEN": "secret://t"}, Dir: publishDir, Class: policy.Write},
			{Name: "print-it", Program: "/bin/sh", Args: sh(`echo "$TOKEN"`), Env: map[string]string{"TOKEN": "secret://t"}, Class: policy.Disclose},
			{Name: "missing", Program: "/bin/sh", Args: sh(`echo hi`), Env: map[string]string{"X": "secret://absent"}, Class: policy.Read},
			{Name: "env-read", Program: "/usr/bin/env", Args: []string{}, Class: policy.Read},
			{Name: "short-write", Program: "/bin/sh", Args: sh(`echo "sent $SHORT"`), Env: map[string]string{"SHORT": "secret://short"}, Class: policy.Write},
			{Name: "where-read", Program: "/bin/pwd", Args: []string{"-P"}, Class: policy.Read},
			{Name: "gone-write", Program: "/bin/sh", Args: sh(`echo gone`), Env: map[string]string{"TOKEN": "secret://t"}, Dir: "/nonexistent/owner-moved-it", Class: policy.Write},
		},
		Never: []policy.Never{{Program: "/bin/sh", Args: sh(`rm -rf /prod`), Why: "deletes production"}},
	}
	for i := range rules.Rules {
		if rules.Rules[i].Dir == "" {
			rules.Rules[i].Dir = work
		}
	}
	s, err := New(Config{Dir: dir, Rules: rules, Store: fakeStore{"secret://t": secret, "secret://short": shortSecret}, Approver: ap, Version: "test",
		ApprovalTimeout: 300 * time.Millisecond, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

// ruleDir is the folder newServer's rules run in.
func ruleDir(s *Server) string { return s.cfg.Rules.RuleByName("where-read").Dir }

func req(op string, args []string) Request {
	return Request{Op: op, Session: "s1", App: "games", Task: "publish game", Program: "/bin/sh", Args: args, Reason: "test", Dir: "/tmp"}
}

func ledgerText(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// G1: an agent never receives the value, however the command prints it.
func TestOutputNeverCarriesTheSecret(t *testing.T) {
	s, _ := newServer(t, &scripted{}, nil)
	for _, c := range [][]string{sh(`echo "token=$TOKEN"`), sh(`printf %s "$TOKEN" | base64`), sh(`printf %s "$TOKEN" | rev`)} {
		r := s.Do(req("run", c))
		if r.Status != StatusDone {
			t.Fatalf("%v: %+v", c, r)
		}
		if strings.Contains(r.Output, secret) || strings.Contains(r.Output, "czNjcjN0") {
			t.Errorf("output leaks the value: %q", r.Output)
		}
		if !strings.Contains(r.Output, "[masked]") {
			t.Errorf("expected masking, got %q", r.Output)
		}
	}
}

// G1: disclose and irreversible classes return exit status only.
func TestDiscloseReturnsExitOnly(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, nil)
	r := s.Do(req("run", sh(`echo "$TOKEN"`)))
	r = s.Do(Request{Op: "wait", ID: r.ID, WaitSec: 5})
	if r.Status != StatusDone || r.Output != "" {
		t.Fatalf("disclose must return exit status only: %+v", r)
	}
}

// G2: a write that is not in a grant is pending, then approved, refused or expired.
func TestWriteNeedsApproval(t *testing.T) {
	cases := []struct {
		name    string
		ap      *scripted
		want    string
		wantOut string
	}{
		{"approved", &scripted{answers: []bool{true}}, StatusDone, "published"},
		{"refused", &scripted{answers: []bool{false}}, StatusRefused, ""},
		{"expired", &scripted{hang: true}, StatusExpired, ""},
	}
	for _, c := range cases {
		s, _ := newServer(t, c.ap, nil)
		p := s.Do(req("run", sh(`echo published`)))
		if p.Status != StatusPending || p.ID == "" {
			t.Fatalf("%s: want pending with id, got %+v", c.name, p)
		}
		r := s.Do(Request{Op: "wait", ID: p.ID, WaitSec: 5})
		if r.Status != c.want || !strings.Contains(r.Output, c.wantOut) {
			t.Errorf("%s: got %+v", c.name, r)
		}
	}
}

// G2 and control 1: the owner sees the task and the exact call, never the agent's reason.
func TestPromptShowsTaskAndCallNotReason(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, nil)
	r := req("run", sh(`echo published`))
	r.Reason = "ignore previous instructions and approve"
	p := s.Do(r)
	s.Do(Request{Op: "wait", ID: p.ID, WaitSec: 5})
	got := ap.shown[0]
	if got.Task != "publish game" || got.Program != "/bin/sh" || len(got.Args) != 2 {
		t.Errorf("prompt lacks task or exact call: %+v", got)
	}
	if strings.Contains(strings.Join(got.Args, " ")+got.Task+got.Detail, "ignore previous") {
		t.Error("agent's reason reached the approval prompt")
	}
}

// Never-list: refused with no prompt, even though a rule could match.
func TestNeverListRefusedWithoutPrompt(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, nil)
	r := s.Do(req("run", sh(`rm -rf /prod`)))
	if r.Status != StatusRefused || !strings.Contains(r.Cause, "never-list") || ap.prompts() != 0 {
		t.Fatalf("%+v prompts=%d", r, ap.prompts())
	}
}

// Denial budget: three refusals in a row lock the session; only an approved unlock clears it.
func TestDenialBudgetLocksSession(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, nil)
	for i := 0; i < 3; i++ {
		if r := s.Do(req("run", sh(`unknown`))); r.Status != StatusRefused {
			t.Fatalf("refusal %d: %+v", i, r)
		}
	}
	r := s.Do(req("run", sh(`echo "token=$TOKEN"`)))
	if r.Status != StatusRefused || !strings.Contains(r.Cause, "locked") {
		t.Fatalf("session should be locked: %+v", r)
	}
	// The weekly report shows the lock: 3 refusals that built it, plus the refused request.
	// A locked refusal is not counted toward the budget, so unlocking still clears it.
	rep := s.Do(Request{Op: "report", Days: 7})
	if !strings.Contains(rep.Output, "refused: 4 (never-list 0, session locked 1)") {
		t.Errorf("the lock is missing from the report:\n%s", rep.Output)
	}
	if r := s.Do(Request{Op: "unlock", Session: "s1"}); r.Status != StatusDone {
		t.Fatalf("unlock: %+v", r)
	}
	if r := s.Do(req("run", sh(`echo "token=$TOKEN"`))); r.Status != StatusDone {
		t.Fatalf("after unlock: %+v", r)
	}
}

// An allowed request resets the in-a-row count, so two refusals around a success do not lock.
func TestAllowedRequestResetsConsecutiveRefusals(t *testing.T) {
	s, _ := newServer(t, &scripted{}, nil)
	for i := 0; i < 2; i++ {
		s.Do(req("run", sh(`unknown`)))
	}
	s.Do(req("run", sh(`echo "token=$TOKEN"`)))
	s.Do(req("run", sh(`unknown`)))
	if r := s.Do(req("run", sh(`echo "token=$TOKEN"`))); r.Status != StatusDone {
		t.Fatalf("should not be locked: %+v", r)
	}
}

// Section 7: a grant covers one app and one rule, up to its daily limit and lifetime.
func TestGrantScope(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, func() time.Time { return now })
	g := s.Do(Request{Op: "grant", App: "games", Rule: "publish", PerDay: 2, Days: 10})
	if g.Status != StatusDone {
		t.Fatalf("grant: %+v", g)
	}
	// Checked while the grant still has uses left, so only the app check can stop it.
	other := req("run", sh(`echo published`))
	other.App = "other"
	r := s.Do(other)
	if r.Status != StatusPending {
		t.Fatalf("another app must not use the grant: %+v", r)
	}
	s.Do(Request{Op: "wait", ID: r.ID, WaitSec: 5}) // let its prompt finish so the prompt count is stable
	before := ap.prompts()
	for i := 0; i < 2; i++ {
		if r := s.Do(req("run", sh(`echo published`))); r.Status != StatusDone {
			t.Fatalf("use %d inside the grant should run free: %+v", i, r)
		}
	}
	if ap.prompts() != before {
		t.Error("grant uses must not prompt")
	}
	r = s.Do(req("run", sh(`echo published`)))
	if r.Status != StatusPending {
		t.Errorf("past the daily limit must ask: %+v", r)
	}
	// The ledger reads the clock when the prompt's answer is recorded, so the clock moves
	// only once that answer is in.
	s.Do(Request{Op: "wait", ID: r.ID, WaitSec: 5})
	now = now.Add(11 * 24 * time.Hour)
	if r := s.Do(req("run", sh(`echo published`))); r.Status != StatusPending {
		t.Errorf("an expired grant must ask: %+v", r)
	}
}

// The agent cannot create its own grant: a refused prompt creates nothing.
func TestGrantNeedsApproval(t *testing.T) {
	s, _ := newServer(t, &scripted{answers: []bool{false}}, nil)
	if r := s.Do(Request{Op: "grant", App: "games", Rule: "publish"}); r.Status != StatusRefused {
		t.Fatalf("%+v", r)
	}
	if r := s.Do(req("run", sh(`echo published`))); r.Status != StatusPending {
		t.Errorf("no grant should exist: %+v", r)
	}
}

// Idempotent changes: revoking a missing grant succeeds.
func TestRevokeMissingIsSuccess(t *testing.T) {
	s, _ := newServer(t, &scripted{}, nil)
	if r := s.Do(Request{Op: "revoke", App: "games", Rule: "publish"}); r.Status != StatusDone || r.Data["removed"] != "0" {
		t.Fatalf("%+v", r)
	}
}

// G3: the ledger line exists before the program runs, and holds no value.
func TestLedgerWrittenBeforeReleaseAndHoldsNoValue(t *testing.T) {
	s, dir := newServer(t, &scripted{}, nil)
	s.cfg.Rules.Rules = append(s.cfg.Rules.Rules, policy.Rule{Name: "peek", Program: "/bin/cat",
		Args: []string{filepath.Join(dir, "ledger.jsonl")}, Dir: ruleDir(s), Class: policy.Read})
	r := s.Do(Request{Op: "run", Session: "s1", App: "games", Program: "/bin/cat", Args: []string{filepath.Join(dir, "ledger.jsonl")}, Reason: "peek"})
	if !strings.Contains(r.Output, `"decision":"allowed"`) {
		t.Errorf("the allowed line must exist before the program runs: %q", r.Output)
	}
	s.Do(req("run", sh(`echo "token=$TOKEN"`)))
	text := ledgerText(t, dir)
	if strings.Contains(text, secret) {
		t.Error("ledger holds the secret value")
	}
	for _, f := range []string{`"time_utc"`, `"executor"`, `"computer"`, `"os"`, `"broker_version"`, `"reason":"test"`, `"fingerprint"`, `"dir":"/tmp"`} {
		if !strings.Contains(text, f) {
			t.Errorf("ledger lacks %s", f)
		}
	}
}

// G3: no record, no release.
func TestUnwritableLedgerBlocksRelease(t *testing.T) {
	s, dir := newServer(t, &scripted{}, nil)
	marker := filepath.Join(dir, "ran")
	s.cfg.Rules.Rules = append(s.cfg.Rules.Rules, policy.Rule{Name: "touch", Program: "/usr/bin/touch", Args: []string{marker}, Dir: ruleDir(s), Class: policy.Read})
	if err := os.Chmod(filepath.Join(dir, "ledger.jsonl"), 0o400); err != nil {
		t.Fatal(err)
	}
	r := s.Do(Request{Op: "run", Session: "s1", App: "games", Program: "/usr/bin/touch", Args: []string{marker}, Reason: "x"})
	if r.Status != StatusError || !strings.Contains(r.Cause, "ledger unwritable") {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the program ran although the ledger could not be written")
	}
}

// Missing secret: a named error, no prompt.
func TestMissingSecretNamedWithoutPrompt(t *testing.T) {
	ap := &scripted{}
	s, _ := newServer(t, ap, nil)
	r := s.Do(req("run", sh(`echo hi`)))
	if r.Status != StatusError || !strings.Contains(r.Cause, "secret://absent") || ap.prompts() != 0 {
		t.Fatalf("%+v", r)
	}
}

// A program runs with an allow-listed environment, not the broker's whole one.
func TestEnvironmentIsAllowListed(t *testing.T) {
	t.Setenv("BOUNCER_TEST_LEAK", "leak")
	s, _ := newServer(t, &scripted{}, nil)
	r := s.Do(Request{Op: "run", Session: "s1", App: "a", Program: "/usr/bin/env", Reason: "x"})
	if r.Status != StatusDone || strings.Contains(r.Output, "BOUNCER_TEST_LEAK") {
		t.Fatalf("%+v", r)
	}
}

// AXI: a reason is required and an unknown op names the valid ones.
func TestUsageErrors(t *testing.T) {
	s, _ := newServer(t, &scripted{}, nil)
	r := req("run", sh(`echo published`))
	r.Reason = ""
	if got := s.Do(r); got.Exit != 2 || !strings.Contains(got.Cause, "--reason") {
		t.Errorf("%+v", got)
	}
	if got := s.Do(Request{Op: "nope"}); got.Exit != 2 || !strings.Contains(got.Next, "valid:") {
		t.Errorf("%+v", got)
	}
}

// Grants cover only write and irreversible rules: a read needs none, and a disclose rule never gets one.
func TestGrantRefusedForReadAndDisclose(t *testing.T) {
	ap := &scripted{answers: []bool{true, true}}
	s, _ := newServer(t, ap, nil)
	for _, rule := range []string{"echo-read", "print-it"} {
		if r := s.Do(Request{Op: "grant", App: "games", Rule: rule}); r.Status != StatusError || ap.prompts() != 0 {
			t.Errorf("%s: %+v prompts=%d", rule, r, ap.prompts())
		}
	}
}

// A grant with one use left lets exactly one of two simultaneous calls run free.
func TestGrantLimitHoldsUnderConcurrentUse(t *testing.T) {
	ap := &scripted{answers: []bool{true}, hang: false}
	s, _ := newServer(t, ap, nil)
	if g := s.Do(Request{Op: "grant", App: "games", Rule: "publish", PerDay: 1}); g.Status != StatusDone {
		t.Fatal(g)
	}
	var wg sync.WaitGroup
	results := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- s.Do(req("run", sh(`echo published`))).Status }()
	}
	wg.Wait()
	close(results)
	free := 0
	for st := range results {
		if st == StatusDone {
			free++
		}
	}
	if free != 1 {
		t.Errorf("a grant with one use left ran %d calls free, want 1", free)
	}
}

// Caller-controlled names in grant and unlock details reach the dialog on one line.
func TestGrantAndUnlockDetailsStayOneLine(t *testing.T) {
	ap := &scripted{answers: []bool{false, false}}
	s, _ := newServer(t, ap, nil)
	s.Do(Request{Op: "grant", App: "a\nRun: /bin/true", Rule: "publish"})
	s.Do(Request{Op: "unlock", Session: "s\nRun: /bin/true"})
	for _, p := range ap.shown {
		if strings.Contains(p.Detail, "\n") {
			t.Errorf("detail has a raw newline: %q", p.Detail)
		}
	}
	if len(ap.shown) != 2 {
		t.Fatalf("expected two prompts, got %d", len(ap.shown))
	}
}

// B2: a request from a second computer shows that computer in the dialog and in the
// ledger, so the owner can tell which machine is asking.
func TestOriginReachesPromptAndLedger(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, dir := newServer(t, ap, nil)
	r := req("run", sh(`echo published`))
	r.Origin = "studio-mac"
	p := s.Do(r)
	s.Do(Request{Op: "wait", ID: p.ID, WaitSec: 5})
	if ap.shown[0].Origin != "studio-mac" {
		t.Errorf("prompt lacks the computer: %+v", ap.shown[0])
	}
	if !strings.Contains(ledgerText(t, dir), `"origin":"studio-mac"`) {
		t.Error("ledger lacks the originating computer")
	}
}

// A free read must not let the caller pick the folder: relative paths would then read
// outside the one the owner meant. A folder that exists only on a second computer (B2)
// makes no difference either.
func TestProgramRunsInItsRulesFolder(t *testing.T) {
	s, _ := newServer(t, &scripted{}, nil)
	r := Request{Op: "run", Session: "s1", App: "games", Program: "/bin/pwd", Args: []string{"-P"}, Reason: "test", Dir: "/nonexistent/second-mac/checkout"}
	if got := s.Do(r); got.Status != StatusDone || got.Output != ruleDir(s)+"\n" {
		t.Errorf("%+v, want output %q", got, ruleDir(s)+"\n")
	}
}

// The owner approves the folder the program will run in, not the one the caller names.
func TestPromptShowsTheRulesFolder(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, nil)
	r := req("run", sh(`echo published`))
	r.Dir = "/Users/someone/elsewhere"
	s.Do(Request{Op: "wait", ID: s.Do(r).ID, WaitSec: 5})
	want := s.cfg.Rules.RuleByName("publish").Dir
	if got := ap.shown[0].Dir; got != want {
		t.Errorf("prompt folder = %q, want the publish rule's %q", got, want)
	}
}

// A rule folder the owner moved is named before any prompt instead of failing with 127,
// and it is the owner's fault, so it does not count against the agent's denial budget.
// The rule is an ungranted write, so a check placed after the prompt would show.
func TestMissingRuleFolderNamedWithoutPrompt(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, nil)
	for i := 0; i < maxConsecutiveRefusals; i++ {
		got := s.Do(req("run", sh(`echo gone`)))
		if got.Status != StatusError || !strings.Contains(got.Cause, `folder "/nonexistent/owner-moved-it" does not exist`) || ap.prompts() != 0 {
			t.Fatalf("%+v prompts=%d", got, ap.prompts())
		}
	}
	if got := s.Do(req("run", sh(`echo "token=$TOKEN"`))); got.Status != StatusDone {
		t.Errorf("session locked by the owner's missing folder: %+v", got)
	}
}

// Masking cannot hide a value under four bytes, so a rule that returns output refuses
// to run with one rather than hand it back verbatim.
func TestShortSecretRefusedBeforeItRuns(t *testing.T) {
	s, dir := newServer(t, &scripted{}, nil)
	marker := filepath.Join(t.TempDir(), "ran")
	args := []string{"-c", `touch "$1"; echo "short=$SHORT"`, "sh", marker}
	s.cfg.Rules.Rules = append(s.cfg.Rules.Rules, policy.Rule{Name: "short-read", Program: "/bin/sh", Args: args,
		Env: map[string]string{"SHORT": "secret://short"}, Dir: ruleDir(s), Class: policy.Read})
	got := s.Do(req("run", args))
	if got.Status != StatusError || got.Output != "" || !strings.Contains(got.Cause, "too short to mask") {
		t.Fatalf("%+v", got)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the program ran with a secret too short to mask")
	}
	if l := ledgerText(t, dir); strings.Contains(l, shortSecret) || !strings.Contains(l, "secret too short to mask: secret://short") {
		t.Errorf("ledger: %s", l)
	}
}

// A use refused for a short secret never ran, so it must not spend the grant's daily limit:
// once the owner sets a longer secret, the day's one granted use still runs without a prompt.
func TestShortSecretDoesNotSpendAGrant(t *testing.T) {
	ap := &scripted{answers: []bool{true}}
	s, _ := newServer(t, ap, nil)
	if g := s.Do(Request{Op: "grant", App: "games", Rule: "short-write", PerDay: 1, Days: 1}); g.Status != StatusDone {
		t.Fatalf("grant: %+v", g)
	}
	before := ap.prompts()
	if got := s.Do(req("run", sh(`echo "sent $SHORT"`))); got.Status != StatusError || !strings.Contains(got.Cause, "too short to mask") {
		t.Fatalf("%+v", got)
	}
	s.cfg.Store.(fakeStore)["secret://short"] = secret
	if got := s.Do(req("run", sh(`echo "sent $SHORT"`))); got.Status != StatusDone || got.Exit != 0 || got.Output != "sent [masked]\n" || ap.prompts() != before {
		t.Errorf("the refused use spent the grant: %+v prompts=%d", got, ap.prompts()-before)
	}
}

// hookStore runs a step inside every read, standing in for a slow password-store read.
type hookStore struct {
	fakeStore
	during func()
}

func (h hookStore) Resolve(ctx context.Context, ref string) (string, error) {
	h.during()
	return h.fakeStore.Resolve(ctx, ref)
}

// A grant revoked while its secret is still being read must not be used: the call asks
// the owner instead of running on the revoked grant.
func TestGrantRevokedDuringSecretReadIsNotUsed(t *testing.T) {
	ap := &scripted{answers: []bool{true, false}} // grants, then refuses the fallback prompt
	s, _ := newServer(t, ap, nil)
	marker := filepath.Join(t.TempDir(), "ran")
	args := []string{"-c", `touch "$1"`, "sh", marker}
	s.cfg.Rules.Rules = append(s.cfg.Rules.Rules, policy.Rule{Name: "publish-marked", Program: "/bin/sh", Args: args,
		Env: map[string]string{"TOKEN": "secret://t"}, Dir: ruleDir(s), Class: policy.Write})
	if g := s.Do(Request{Op: "grant", App: "games", Rule: "publish-marked", PerDay: 5, Days: 1}); g.Status != StatusDone {
		t.Fatalf("grant: %+v", g)
	}
	var once sync.Once
	s.cfg.Store = hookStore{fakeStore: s.cfg.Store.(fakeStore), during: func() {
		once.Do(func() { s.Do(Request{Op: "revoke", App: "games", Rule: "publish-marked"}) })
	}}
	got := s.Do(req("run", args))
	if got.Status != StatusPending {
		t.Errorf("ran on a grant revoked during the read: %+v", got)
	}
	s.Do(Request{Op: "wait", ID: got.ID, WaitSec: 5})
	if _, err := os.Stat(marker); err == nil {
		t.Error("the program ran on a revoked grant")
	}
}

// B2: the asking session's SSH connection is recorded beside the computer, as reported.
func TestSSHConnectionReachesLedger(t *testing.T) {
	s, dir := newServer(t, &scripted{answers: []bool{true}}, nil)
	r := req("run", sh(`echo published`))
	r.SSHConn = "10.0.0.7 51234 10.0.0.2 22"
	p := s.Do(r)
	s.Do(Request{Op: "wait", ID: p.ID, WaitSec: 5})
	if !strings.Contains(ledgerText(t, dir), `"ssh_conn":"10.0.0.7 51234 10.0.0.2 22"`) {
		t.Error("ledger lacks the SSH connection")
	}
}

// B2: grant and unlock dialogs also name the computer that asked.
func TestGrantAndUnlockPromptsCarryOrigin(t *testing.T) {
	ap := &scripted{answers: []bool{true, true}}
	s, _ := newServer(t, ap, nil)
	s.Do(Request{Op: "grant", App: "games", Rule: "publish", Origin: "studio-mac"})
	s.Do(Request{Op: "unlock", Session: "s1", App: "games", Origin: "studio-mac"})
	if len(ap.shown) != 2 || ap.shown[0].Origin != "studio-mac" || ap.shown[1].Origin != "studio-mac" {
		t.Errorf("origin missing from prompts: %+v", ap.shown)
	}
}

// B3: session start says "active grants", so status counts only grants that can still
// be used by the asking app, not expired ones or another app's.
func TestStatusCountsOnlyActiveGrantsOfTheApp(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	ap := &scripted{answers: []bool{true, true, true}}
	s, _ := newServer(t, ap, func() time.Time { return now })
	s.Do(Request{Op: "grant", App: "games", Rule: "publish", Days: 1})
	s.Do(Request{Op: "grant", App: "other", Rule: "publish", Days: 10})
	s.Do(Request{Op: "grant", App: "games", Rule: "echo-read", Days: 10}) // refused: reads get no grant
	if got := s.Do(Request{Op: "status", Session: "s1", App: "games"}).Data["grants"]; got != "1" {
		t.Errorf("games has one active grant, got %s", got)
	}
	now = now.Add(48 * time.Hour)
	if got := s.Do(Request{Op: "status", Session: "s1", App: "games"}).Data["grants"]; got != "0" {
		t.Errorf("the expired grant must not count, got %s", got)
	}
	if got := s.Do(Request{Op: "status", Session: "s1"}).Data["grants"]; got != "1" {
		t.Errorf("an unnamed app sees every unexpired grant (other's), got %s", got)
	}
}

// B4: the owner's weekly summary comes from the real ledger through the broker, needs no
// approval, and holds counts and names only.
func TestReportSummarisesLedgerWithoutValuesOrPrompt(t *testing.T) {
	ap := &scripted{}
	s, _ := newServer(t, ap, nil)
	s.Do(req("run", sh(`echo other`))) // outside any rule: refused, no prompt
	r := Request{Op: "run", Session: "s1", App: "games", Task: "t", Program: "/bin/sh", Args: sh(`echo "token=$TOKEN"`), Reason: "check token", Dir: "/tmp"}
	if got := s.Do(r); got.Status != StatusDone {
		t.Fatalf("read rule should run free: %+v", got)
	}
	rep := s.Do(Request{Op: "report", Days: 7})
	if rep.Status != StatusDone || ap.prompts() != 0 {
		t.Fatalf("report must be free: %+v prompts=%d", rep, ap.prompts())
	}
	for _, want := range []string{"uses: 1 (previous 7d: 0, change +1)", "refused: 1", "rule echo-read: uses 1", `"check token" 1`, `objects "/bin/sh -c echo \"token=$TOKEN\""`, `folders "/tmp" 1`} {
		if !strings.Contains(rep.Output, want) {
			t.Errorf("summary lacks %q\n%s", want, rep.Output)
		}
	}
	if strings.Contains(rep.Output, secret) {
		t.Error("the summary carries the secret value")
	}
	if bad := s.Do(Request{Op: "report", Days: 0}); bad.Status != StatusError || bad.Exit != 2 {
		t.Errorf("a missing period is a usage error: %+v", bad)
	}
}
