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
	Dir     string
	Secrets []string
	Class   string
	Detail  string
}

// Approver asks the owner. Method is how they proved it: touchid or password.
type Approver interface {
	Approve(ctx context.Context, p Prompt) (method string, ok bool, err error)
}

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
	}
	return Response{Status: StatusError, Exit: 2, Cause: fmt.Sprintf("unknown op %q", req.Op), Next: "valid: run, wait, grant, revoke, unlock, status"}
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
	e.PID, e.PPID = req.PID, req.PPID
	e.Computer, _ = os.Hostname()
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

func (s *Server) run(req Request) Response {
	if req.Reason == "" {
		return Response{Status: StatusError, Exit: 2, Cause: "missing required flag --reason", Next: "add --reason \"why this is needed\""}
	}
	if req.Session == "" {
		return Response{Status: StatusError, Exit: 2, Cause: "missing session", Next: "start the agent from a launcher that sets BOUNCER_SESSION"}
	}
	s.mu.Lock()
	locked := s.session(req.Session).locked
	s.mu.Unlock()
	if locked {
		return refuse("session locked after repeated refusals", "the owner unlocks with Touch ID: bouncer-axi unlock")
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
	base := ledger.Entry{Program: prog, Rule: rule.Name, Class: string(rule.Class), Secrets: secretRefs(rule)}
	// Missing references fail before any prompt so the owner is never asked for something that cannot run.
	for _, ref := range base.Secrets {
		if ok, err := s.cfg.Store.Exists(context.Background(), ref); err != nil || !ok {
			return Response{Status: StatusError, Exit: 1, Cause: "missing secret " + ref, Next: "the owner adds " + ref + " to the secrets mapping"}
		}
	}
	via := ""
	switch rule.Class {
	case policy.Read:
		via = "free"
	case policy.Write, policy.Irreversible:
		if g := s.usableGrant(req.App, rule.Name); g != nil {
			via = "grant:" + g.ID
		}
	}
	if via != "" {
		e := base
		e.Decision, e.Via = "allowed", via
		return s.release(req, rule, e)
	}
	return s.pending(req, rule, base)
}

func secretRefs(r *policy.Rule) []string {
	var out []string
	for _, ref := range r.Env {
		out = append(out, ref)
	}
	sortStrings(out)
	return out
}

func sortStrings(a []string) {
	for i := range a {
		for j := i + 1; j < len(a); j++ {
			if a[j] < a[i] {
				a[i], a[j] = a[j], a[i]
			}
		}
	}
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

func (s *Server) pending(req Request, rule *policy.Rule, base ledger.Entry) Response {
	id := newID()
	j := &job{done: make(chan struct{})}
	s.mu.Lock()
	s.jobs[id] = j
	s.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.ApprovalTimeout)
		defer cancel()
		method, ok, err := s.cfg.Approver.Approve(ctx, Prompt{
			Kind: "use", App: req.App, Task: req.Task, Program: base.Program, Args: req.Args, Dir: req.Dir,
			Secrets: base.Secrets, Class: base.Class,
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
			j.resp = s.release(req, rule, e)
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

// release writes the ledger line first; a failed write means nothing is released.
func (s *Server) release(req Request, rule *policy.Rule, e ledger.Entry) Response {
	if err := s.led.Append(s.entry(req, e)); err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable; nothing released", Next: "the owner fixes the ledger file"}
	}
	s.recordAllowed(req)
	values := map[string]string{}
	var all []string
	env := baseEnv()
	for name, ref := range rule.Env {
		v, err := s.cfg.Store.Resolve(context.Background(), ref)
		if err != nil {
			_ = s.led.Append(s.entry(req, ledger.Entry{Decision: "result", Program: e.Program, Rule: rule.Name, Result: "secret unavailable: " + ref}))
			return Response{Status: StatusError, Exit: 1, Cause: "missing secret " + ref, Next: "the owner adds it to the secrets mapping"}
		}
		values[ref] = v
		all = append(all, v)
		env = append(env, name+"="+v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.RunTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.Program, req.Args...)
	cmd.Dir = req.Dir
	cmd.Env = env
	out, runErr := cmd.CombinedOutput()
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = 127
		}
	}
	var fps []string
	for _, ref := range e.Secrets {
		fps = append(fps, mask.Fingerprint(s.fpKey, values[ref]))
	}
	_ = s.led.Append(s.entry(req, ledger.Entry{Decision: "result", Program: e.Program, Rule: rule.Name, Class: e.Class,
		Result: fmt.Sprintf("exit %d", code), Fingerprint: strings.Join(fps, ",")}))
	resp := Response{Status: StatusDone, Exit: code}
	if rule.Class.ReturnsOutput() {
		resp.Output = mask.Apply(string(out), all)
	}
	return resp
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
