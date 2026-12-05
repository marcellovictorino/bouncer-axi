package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

const home = `bouncer-axi: gives agents secrets without showing them
version: %s
commands:
  run --reason <why> [--dir <dir>] -- <program> [args...]   ask to run a program that needs a secret
  api --reason <why> --method <M> --path </p> [--body <json>]   call an API through the broker, which adds the key
  wait <id> [--seconds <n>]                                 wait for an approval to be decided
  status                                                    grants, rules and whether this session is locked
  grant --app <app> --rule <rule> [--per-day <n>] [--days <n>]   owner only: Always allow, needs Touch ID
  revoke --app <app> --rule <rule>                          remove a grant
  unlock                                                    owner only: clear a locked session, needs Touch ID
  report [--since <n>d]                                     weekly summary of uses, grants and refusals, no secret values
  serve                                                     start the broker (the owner's login session)
  skill <usage|grant|audit-setup|audit-prompt>               print an agent skill or the audit prompt, generated from this view
  hook <pretooluse|session-start>                           Claude Code hooks; read the event on stdin
  setup --settings <file> [--command <path>]                owner only: add the two hooks to a Claude Code settings file
environment: BOUNCER_HOME, BOUNCER_SOCKET (a forwarded broker socket), BOUNCER_SESSION, BOUNCER_APP, BOUNCER_TASK
`

// env abstracts what the commands read from the machine so tests stay hermetic.
type env interface {
	Call(socket string, r broker.Request, timeout time.Duration) (broker.Response, error)
	Serve(home string, out io.Writer) int
	PID() (int, int)
	Host() string
	Stdin() io.Reader
}

type realEnv struct{}

func (realEnv) Call(s string, r broker.Request, t time.Duration) (broker.Response, error) {
	return broker.Call(s, r, t)
}

type spec struct {
	flags  map[string]bool // name -> takes a value
	minPos int
}

var commands = map[string]spec{
	"run":    {flags: map[string]bool{"--reason": true, "--dir": true}},
	"api":    {flags: map[string]bool{"--reason": true, "--method": true, "--path": true, "--body": true}},
	"wait":   {flags: map[string]bool{"--seconds": true}, minPos: 1},
	"status": {flags: map[string]bool{}},
	"grant":  {flags: map[string]bool{"--app": true, "--rule": true, "--per-day": true, "--days": true}},
	"revoke": {flags: map[string]bool{"--app": true, "--rule": true}},
	"unlock": {flags: map[string]bool{}},
	"serve":  {flags: map[string]bool{}},
	"report": {flags: map[string]bool{"--since": true}},
	"skill":  {flags: map[string]bool{}, minPos: 1},
	"hook":   {flags: map[string]bool{}, minPos: 1},
	"setup":  {flags: map[string]bool{"--settings": true, "--command": true}},
}

func say(out io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(out, format, a...) }

func usage(out io.Writer, cause, valid string) int {
	say(out, "status: error\ncause: %s\nvalid: %s\n", cause, valid)
	return 2
}

func dispatch(args []string, out io.Writer, getenv func(string) string, e env) int {
	if len(args) == 0 {
		say(out, home, version)
		return 0
	}
	if args[0] == "--version" {
		if len(args) > 1 {
			return usage(out, fmt.Sprintf("unknown argument %q", args[1]), "--version takes no arguments")
		}
		say(out, "%s\n", version)
		return 0
	}
	if args[0] == "--help" || args[0] == "help" {
		say(out, home, version)
		return 0
	}
	cmd := args[0]
	sp, ok := commands[cmd]
	if !ok {
		names := make([]string, 0, len(commands))
		for n := range commands {
			names = append(names, n)
		}
		sort.Strings(names)
		return usage(out, fmt.Sprintf("unknown command %q", cmd), strings.Join(names, ", ")+", --version")
	}
	flags, rest, bad := parse(args[1:], sp)
	if bad != "" {
		names := make([]string, 0, len(sp.flags))
		for n := range sp.flags {
			names = append(names, n)
		}
		sort.Strings(names)
		v := strings.Join(names, ", ")
		if v == "" {
			v = "no flags"
		}
		return usage(out, bad, v)
	}
	if len(rest) < sp.minPos {
		return usage(out, "missing argument", map[string]string{"wait": "wait <id>", "skill": "skill <usage|grant|audit-setup|audit-prompt>", "hook": "hook <pretooluse|session-start>"}[cmd])
	}
	bhome := getenv("BOUNCER_HOME")
	if bhome == "" {
		h, _ := os.UserHomeDir()
		bhome = filepath.Join(h, ".config", "bouncer-axi")
	}
	if cmd == "serve" {
		return e.Serve(bhome, out)
	}
	if code, done := agentCommand(cmd, rest, flags, bhome, getenv, out, e); done {
		return code
	}
	pid, ppid := e.PID()
	req := broker.Request{Op: cmd, Session: getenv("BOUNCER_SESSION"), App: getenv("BOUNCER_APP"), Task: getenv("BOUNCER_TASK"), PID: pid, PPID: ppid, Origin: e.Host(), SSHConn: getenv("SSH_CONNECTION")}
	timeout := 40 * time.Second
	switch cmd {
	case "run":
		if flags["--reason"] == "" {
			return usage(out, "missing required flag --reason", "run --reason <why> -- <program> [args...]")
		}
		if len(rest) == 0 {
			return usage(out, "missing program after --", "run --reason <why> -- <program> [args...]")
		}
		req.Reason, req.Dir, req.Program, req.Args = flags["--reason"], flags["--dir"], rest[0], rest[1:]
		if req.Dir == "" {
			req.Dir, _ = os.Getwd()
		}
	case "api":
		req.Reason, req.Method, req.Path, req.Body = flags["--reason"], strings.ToUpper(flags["--method"]), flags["--path"], flags["--body"]
		if req.Reason == "" || req.Method == "" || req.Path == "" {
			return usage(out, "missing --reason, --method or --path", "api --reason <why> --method <M> --path </p>")
		}
	case "wait":
		req.ID = rest[0]
		req.WaitSec = atoi(flags["--seconds"], 30)
		timeout = time.Duration(req.WaitSec+10) * time.Second
	case "grant", "revoke":
		req.App, req.Rule = flags["--app"], flags["--rule"]
		if req.App == "" || req.Rule == "" {
			return usage(out, "missing --app or --rule", cmd+" --app <app> --rule <rule>")
		}
		req.PerDay, req.Days = atoi(flags["--per-day"], 0), atoi(flags["--days"], 0)
		timeout = 3 * time.Minute
	case "unlock":
		timeout = 3 * time.Minute
	case "report":
		days, ok := sinceDays(flags["--since"])
		if !ok {
			return usage(out, fmt.Sprintf("bad --since %q", flags["--since"]), "report --since 7d (a number of days, 1 to 366)")
		}
		req.Days = days
	}
	if req.Session == "" && (cmd == "run" || cmd == "api" || cmd == "status" || cmd == "unlock" || cmd == "report") {
		req.Session = "default"
	}
	sock := getenv("BOUNCER_SOCKET")
	if sock == "" {
		sock = filepath.Join(bhome, "run", "broker.sock")
	}
	resp, err := e.Call(sock, req, timeout)
	if err != nil {
		say(out, "status: error\ncause: %v\nnext: the owner starts it with: bouncer-axi serve\n", err)
		return 1
	}
	return render(out, resp)
}

func atoi(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

// parse reads flags up to "--", then the rest is positional. Unknown flags fail by name.
func parse(args []string, sp spec) (map[string]string, []string, string) {
	flags := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return flags, args[i+1:], ""
		}
		if !strings.HasPrefix(a, "--") {
			return flags, args[i:], ""
		}
		takes, ok := sp.flags[a]
		if !ok {
			return nil, nil, fmt.Sprintf("unknown flag %q", a)
		}
		if takes {
			if i+1 >= len(args) {
				return nil, nil, fmt.Sprintf("flag %s needs a value", a)
			}
			i++
			flags[a] = args[i]
		} else {
			flags[a] = "true"
		}
	}
	return flags, nil, ""
}

func render(out io.Writer, r broker.Response) int {
	say(out, "status: %s\n", r.Status)
	if r.ID != "" {
		say(out, "id: %s\n", r.ID)
	}
	if r.Status == broker.StatusDone && r.Output != "" || r.Status == broker.StatusDone && r.Data == nil {
		say(out, "exit: %d\n", r.Exit)
	}
	keys := make([]string, 0, len(r.Data))
	for k := range r.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		say(out, "%s: %s\n", k, r.Data[k])
	}
	if r.Cause != "" {
		say(out, "cause: %s\n", r.Cause)
	}
	if r.Next != "" {
		say(out, "next: %s\n", r.Next)
	}
	if r.Output != "" {
		say(out, "output:\n")
		for _, l := range strings.Split(strings.TrimRight(r.Output, "\n"), "\n") {
			say(out, "  %s\n", l)
		}
	}
	switch {
	case r.Status == broker.StatusDone && r.Exit == 0, r.Status == broker.StatusPending:
		return 0
	}
	return 1
}

// sinceDays reads "7d" or "7"; empty means a week.
func sinceDays(s string) (int, bool) {
	if s == "" {
		return 7, true
	}
	n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
	return n, err == nil && n >= 1 && n <= 366
}
