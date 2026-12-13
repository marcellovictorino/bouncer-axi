// Package broker is the long-running process that decides, records and runs.
// An agent asks by program and arguments; the broker never returns a secret value.
package broker

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/marcellovictorino/bouncer-axi/internal/ledger"
	"github.com/marcellovictorino/bouncer-axi/internal/mask"
	"github.com/marcellovictorino/bouncer-axi/internal/policy"
	"github.com/marcellovictorino/bouncer-axi/internal/store"
)

// Prompt is what the owner sees: the task and the exact call, never the agent's reason
// (a hijacked agent writes convincing reasons; the reason goes to the ledger only).
type Prompt struct {
	Kind    string // use, grant, unlock
	App     string
	Task    string
	Program string
	Args    []string
	Dir     string // the rule's folder the program runs in
	Secrets []string
	Class   string
	Detail  string
	Origin  string // computer the request came from, as the caller reports it
}

// Approver asks the owner. Method is the policy that actually succeeded: touchid for a
// fingerprint, password for the account password or Apple Watch fallback.
type Approver interface {
	Approve(ctx context.Context, p Prompt) (method string, ok bool, err error)
}

const maxPromptBody = 600

const (
	maxConsecutiveRefusals = 3
	maxTotalRefusals       = 20
)

// Config wires a Server.
type Config struct {
	Dir             string // holds rules.json, grants.json, ledger.jsonl, fingerprint.key
	Rules           *policy.Rules
	Store           store.Store
	Approver        Approver
	Version         string
	ApprovalTimeout time.Duration
	RunTimeout      time.Duration
	Now             func() time.Time
}

type session struct {
	consecutive, total int
	locked             bool
}

type job struct {
	done chan struct{}
	resp Response
}

// Server holds the broker's state.
type Server struct {
	cfg    Config
	led    *ledger.Ledger
	fpKey  []byte
	mu     sync.Mutex
	useMu  sync.Mutex // makes a grant's limit check and its allowed ledger line one step
	sess   map[string]*session
	jobs   map[string]*job
	grants []policy.Grant
}

// New opens the ledger and grants and prepares the server.
func New(cfg Config) (*Server, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ApprovalTimeout == 0 {
		cfg.ApprovalTimeout = 2 * time.Minute
	}
	if cfg.RunTimeout == 0 {
		cfg.RunTimeout = 5 * time.Minute
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	led, err := ledger.Open(filepath.Join(cfg.Dir, "ledger.jsonl"))
	if err != nil {
		return nil, err
	}
	led.Now = cfg.Now
	key, err := loadKey(filepath.Join(cfg.Dir, "fingerprint.key"))
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, led: led, fpKey: key, sess: map[string]*session{}, jobs: map[string]*job{}}
	if b, err := os.ReadFile(filepath.Join(cfg.Dir, "grants.json")); err == nil {
		if err := json.Unmarshal(b, &s.grants); err != nil {
			return nil, fmt.Errorf("grants: %w", err)
		}
	}
	return s, nil
}

func loadKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		return b, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, k, 0o600)
}

// Serve answers one request per connection until the listener closes.
func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return
	}
	var req Request
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.DisallowUnknownFields()
	var resp Response
	if err := dec.Decode(&req); err != nil {
		resp = Response{Status: StatusError, Exit: 2, Cause: "malformed request: " + err.Error()}
	} else {
		resp = s.Do(req)
	}
	_ = json.NewEncoder(c).Encode(resp)
}

// Do handles one request; exported so tests drive it without a socket.
func (s *Server) Do(req Request) Response {
	switch req.Op {
	case "run":
		return s.run(req)
	case "api":
		return s.api(req)
	case "wait":
		return s.wait(req)
	case "grant":
		return s.grant(req)
	case "revoke":
		return s.revoke(req)
	case "unlock":
		return s.unlock(req)
	case "status":
		return s.status(req)
	case "report":
		return s.report(req)
	}
	return Response{Status: StatusError, Exit: 2, Cause: fmt.Sprintf("unknown op %q", req.Op), Next: "valid: run, api, wait, grant, revoke, unlock, status, report"}
}

func (s *Server) session(id string) *session {
	if s.sess[id] == nil {
		s.sess[id] = &session{}
	}
	return s.sess[id]
}

func (s *Server) entry(req Request, e ledger.Entry) ledger.Entry {
	e.Session, e.App, e.Task, e.Reason = req.Session, req.App, req.Task, req.Reason
	if e.Program == "" {
		e.Program = req.Program
	}
	if e.Args == nil {
		e.Args = req.Args
	}
	if u, err := user.Current(); err == nil {
		e.Executor = u.Username
	}
	e.Dir = req.Dir
	e.PID, e.PPID = req.PID, req.PPID
	e.Computer, _ = os.Hostname()
	e.Origin, e.SSHConn = req.Origin, req.SSHConn
	e.OS = runtime.GOOS + "/" + runtime.GOARCH
	e.Version = s.cfg.Version
	e.LocalIP = localIP()
	return e
}

func localIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}

func refuse(cause, next string) Response {
	return Response{Status: StatusRefused, Exit: 1, Cause: cause, Next: next}
}

// recordRefusal writes the ledger line and counts it against the session's denial budget.
// Callers hold no lock.
func (s *Server) recordRefusal(req Request, e ledger.Entry, cause string) error {
	e.Decision, e.Cause = "refused", cause
	err := s.led.Append(s.entry(req, e))
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.session(req.Session)
	ss.consecutive++
	ss.total++
	if ss.consecutive >= maxConsecutiveRefusals || ss.total >= maxTotalRefusals {
		ss.locked = true
	}
	return err
}

func (s *Server) recordAllowed(req Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.session(req.Session).consecutive = 0
}

// action is what a request would do once allowed: an exec rule or an API route.
type action struct {
	name  string
	class policy.Class
	refs  []string
	exec  func(ctx context.Context, values map[string]string) (output string, code int)
	label string // program or route, for the ledger
	dir   string // where a program runs, shown to the owner; empty for an API route
}

// precheck covers what every request needs before it is matched to an action.
func (s *Server) precheck(req Request) *Response {
	if req.Reason == "" {
		return &Response{Status: StatusError, Exit: 2, Cause: "missing required flag --reason", Next: "add --reason \"why this is needed\""}
	}
	if req.Session == "" {
		return &Response{Status: StatusError, Exit: 2, Cause: "missing session", Next: "start the agent from a launcher that sets BOUNCER_SESSION"}
	}
	s.mu.Lock()
	locked := s.session(req.Session).locked
	s.mu.Unlock()
	if locked {
		// Recorded so the report can show locks, but not counted toward the budget: the
		// session is already locked and a counted line would only inflate the totals.
		if err := s.led.Append(s.entry(req, ledger.Entry{Decision: "refused", Cause: ledger.CauseSessionLocked})); err != nil {
			return &Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable; nothing released", Next: "the owner fixes the ledger file"}
		}
		r := refuse(ledger.CauseSessionLocked, "the owner unlocks with Touch ID: bouncer-axi unlock")
		return &r
	}
	return nil
}

func (s *Server) run(req Request) Response {
	if r := s.precheck(req); r != nil {
		return *r
	}
	prog, err := policy.Resolve(req.Program)
	if err != nil {
		return s.refusal(req, ledger.Entry{}, "program not found or not an absolute path: "+err.Error(), "give the absolute path of an installed program")
	}
	if n := s.cfg.Rules.NeverMatch(prog, req.Args); n != nil {
		return s.refusal(req, ledger.Entry{Program: prog, Class: "never"}, "on the never-list: "+n.Why, "no route; ask the owner to do this by hand")
	}
	rule := s.cfg.Rules.Find(prog, req.Args)
	if rule == nil {
		return s.refusal(req, ledger.Entry{Program: prog}, "outside any rule", "ask the owner to add a rule for this exact command")
	}
	// The rule's folder, never the caller's, is where the program runs. A missing one is the
	// owner's to fix, so it is named before any prompt instead of failing with exit 127,
	// and it does not count against the agent's denial budget.
	if fi, err := os.Stat(rule.Dir); rule.Dir == "" || err != nil || !fi.IsDir() {
		return Response{Status: StatusError, Exit: 1, Cause: "rule " + rule.Name + ": folder " + strconv.Quote(rule.Dir) + " does not exist on the broker computer",
			Next: "the owner fixes the rule's dir in rules.json"}
	}
	act := &action{name: rule.Name, class: rule.Class, refs: secretRefs(rule), label: prog, dir: rule.Dir}
	act.exec = func(ctx context.Context, values map[string]string) (string, int) {
		env := baseEnv()
		for name, ref := range rule.Env {
			env = append(env, name+"="+values[ref])
		}
		cmd := exec.CommandContext(ctx, prog, req.Args...)
		cmd.Dir = rule.Dir
		cmd.Env = env
		out, runErr := cmd.CombinedOutput()
		return string(out), exitCode(runErr)
	}
	return s.proceed(req, act, ledger.Entry{Program: prog})
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 127
}

// proceed decides whether a matched action runs free, under a grant, or asks the owner.
func (s *Server) proceed(req Request, act *action, base ledger.Entry) Response {
	base.Rule, base.Class, base.Secrets = act.name, string(act.class), act.refs
	// Missing references fail before any prompt so the owner is never asked for something that cannot run.
	for _, ref := range act.refs {
		if ok, err := s.cfg.Store.Exists(context.Background(), ref); err != nil || !ok {
			return Response{Status: StatusError, Exit: 1, Cause: "missing secret " + ref, Next: "the owner adds " + ref + " to the secrets mapping"}
		}
	}
	if act.class == policy.Read {
		e := base
		e.Decision, e.Via = "allowed", "free"
		return s.release(req, act, e)
	}
	if (act.class == policy.Write || act.class == policy.Irreversible) && s.usableGrant(req.App, act.name) != nil {
		// The secrets are read before the grant is checked again, so a grant revoked or
		// expired during a slow store read is not used. The daily limit is read from the
		// ledger, so that check and the allowed line must be one step or two concurrent
		// calls could share one use.
		e := base
		values, fail := s.resolve(req, act, e)
		if fail != nil {
			return *fail
		}
		s.useMu.Lock()
		if g := s.usableGrant(req.App, act.name); g != nil {
			e.Decision, e.Via = "allowed", "grant:"+g.ID
			if err := s.led.Append(s.entry(req, e)); err != nil {
				s.useMu.Unlock()
				return ledgerFailed()
			}
			s.useMu.Unlock()
			return s.execute(req, act, e, values)
		}
		s.useMu.Unlock()
	}
	return s.pending(req, act, base)
}

func secretRefs(r *policy.Rule) []string {
	var out []string
	for _, ref := range r.Env {
		out = append(out, ref)
	}
	sort.Strings(out)
	return out
}

func (s *Server) refusal(req Request, e ledger.Entry, cause, next string) Response {
	if err := s.recordRefusal(req, e, cause); err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable; nothing released", Next: "the owner fixes the ledger file"}
	}
	return refuse(cause, next)
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) pending(req Request, act *action, base ledger.Entry) Response {
	id := newID()
	j := &job{done: make(chan struct{})}
	s.mu.Lock()
	s.jobs[id] = j
	s.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.ApprovalTimeout)
		defer cancel()
		method, ok, err := s.cfg.Approver.Approve(ctx, Prompt{
			Kind: "use", App: req.App, Task: req.Task, Program: act.label, Args: promptArgs(req), Dir: act.dir,
			Secrets: base.Secrets, Class: base.Class, Origin: req.Origin,
		})
		switch {
		case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded), err == nil && !ok && ctx.Err() != nil:
			j.resp = s.expire(req, base)
		case err != nil:
			j.resp = s.refusal(req, base, "approval failed: "+err.Error(), "the owner checks the approval dialog")
		case !ok:
			j.resp = s.refusal(req, base, "the owner refused", "do not retry the same request; ask the owner in words")
		default:
			e := base
			e.Decision, e.Via = "approved", method
			j.resp = s.release(req, act, e)
		}
		close(j.done)
	}()
	return Response{Status: StatusPending, ID: id, Next: "bouncer-axi wait " + id}
}

func (s *Server) expire(req Request, base ledger.Entry) Response {
	base.Decision, base.Cause = "expired", "no approval before the timeout"
	if err := s.led.Append(s.entry(req, base)); err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable; nothing released"}
	}
	return Response{Status: StatusExpired, Exit: 1, Cause: "no approval before the timeout", Next: "ask again if still needed"}
}

func (s *Server) wait(req Request) Response {
	s.mu.Lock()
	j := s.jobs[req.ID]
	s.mu.Unlock()
	if j == nil {
		return Response{Status: StatusError, Exit: 1, Cause: "unknown request id " + req.ID, Next: "run the command again"}
	}
	d := time.Duration(req.WaitSec) * time.Second
	if d == 0 {
		d = 30 * time.Second
	}
	select {
	case <-j.done:
		return j.resp
	case <-time.After(d):
		return Response{Status: StatusPending, ID: req.ID, Next: "bouncer-axi wait " + req.ID}
	}
}

// release writes the allowed line before anything runs; a failed write means nothing is released.
func (s *Server) release(req Request, act *action, e ledger.Entry) Response {
	values, fail := s.resolve(req, act, e)
	if fail != nil {
		return *fail
	}
	if err := s.led.Append(s.entry(req, e)); err != nil {
		return ledgerFailed()
	}
	return s.execute(req, act, e, values)
}

// resolve reads the action's secrets before its allowed line is written, so a use that
// cannot run is never recorded as one and never spends a grant's daily limit.
func (s *Server) resolve(req Request, act *action, e ledger.Entry) (map[string]string, *Response) {
	values := map[string]string{}
	for _, ref := range act.refs {
		v, err := s.cfg.Store.Resolve(context.Background(), ref)
		if err != nil {
			_ = s.led.Append(s.entry(req, ledger.Entry{Decision: "result", Program: e.Program, Rule: act.name, Result: "secret unavailable: " + ref}))
			return nil, &Response{Status: StatusError, Exit: 1, Cause: "missing secret " + ref, Next: "the owner adds it to the secrets mapping"}
		}
		// Output goes back only once it is masked, and a value this short cannot be. The
		// owner set the secret, so the refusal does not count against the agent's budget.
		if act.class.ReturnsOutput() && !mask.Maskable(v) {
			x := e
			x.Decision, x.Via, x.Cause = "refused", "", "secret too short to mask: "+ref
			_ = s.led.Append(s.entry(req, x))
			return nil, &Response{Status: StatusError, Exit: 1, Cause: fmt.Sprintf("secret %s is shorter than %d bytes, too short to mask; nothing run", ref, mask.MinLen),
				Next: "the owner uses a longer secret, or makes the rule disclose so only the exit status returns"}
		}
		values[ref] = v
	}
	return values, nil
}

func ledgerFailed() Response {
	return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable; nothing released", Next: "the owner fixes the ledger file"}
}

// execute runs an action whose allowed line is already in the ledger.
func (s *Server) execute(req Request, act *action, e ledger.Entry, values map[string]string) Response {
	s.recordAllowed(req)
	var all []string
	for _, ref := range act.refs {
		all = append(all, values[ref])
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.RunTimeout)
	defer cancel()
	out, code := act.exec(ctx, values)
	var fps []string
	for _, ref := range act.refs {
		fps = append(fps, mask.Fingerprint(s.fpKey, values[ref]))
	}
	_ = s.led.Append(s.entry(req, ledger.Entry{Decision: "result", Program: e.Program, Rule: act.name, Class: e.Class,
		Result: fmt.Sprintf("exit %d", code), Fingerprint: strings.Join(fps, ",")}))
	resp := Response{Status: StatusDone, Exit: code}
	if act.class.ReturnsOutput() {
		resp.Output = mask.Apply(out, all)
	}
	return resp
}

// promptArgs is the exact call the owner sees: program arguments, or the API method and path.
func promptArgs(req Request) []string {
	if req.Op == "api" {
		args := []string{req.Method, req.Path}
		if req.Body != "" {
			// The body decides what a write does, so the owner sees it, cut at a fixed size.
			b := req.Body
			if len(b) > maxPromptBody {
				b = b[:maxPromptBody] + fmt.Sprintf("... (truncated, %d bytes in all)", len(req.Body))
			}
			args = append(args, "body: "+b)
		}
		return args
	}
	return req.Args
}

func baseEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}
