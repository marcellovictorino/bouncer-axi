package main

import (
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/marcellovictorino/bouncer-axi/internal/approver"
	"github.com/marcellovictorino/bouncer-axi/internal/broker"
	"github.com/marcellovictorino/bouncer-axi/internal/policy"
	"github.com/marcellovictorino/bouncer-axi/internal/store"
)

// Serve runs the broker in the owner's login session so the native dialog can appear.
func (realEnv) Serve(home string, out io.Writer) int {
	rules, err := policy.Load(filepath.Join(home, "rules.json"))
	if err != nil {
		say(out, "status: error\ncause: %v\n", err)
		return 1
	}
	mapping, err := store.LoadMapping(filepath.Join(home, "secrets.json"))
	if err != nil {
		say(out, "status: error\ncause: %v\n", err)
		return 1
	}
	op, err := exec.LookPath("op")
	if err != nil {
		say(out, "status: error\ncause: the 1Password command-line tool (op) is not installed\nnext: install it and sign in to the 1Password app\n")
		return 1
	}
	srv, err := broker.New(broker.Config{Dir: home, Rules: rules, Store: &store.OnePassword{Mapping: mapping, Op: op},
		Approver: approver.TouchID{}, Version: version})
	if err != nil {
		say(out, "status: error\ncause: %v\n", err)
		return 1
	}
	dir := filepath.Join(home, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		say(out, "status: error\ncause: %v\n", err)
		return 1
	}
	sock := filepath.Join(dir, "broker.sock")
	_ = os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		say(out, "status: error\ncause: %v\n", err)
		return 1
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		say(out, "status: error\ncause: %v\n", err)
		return 1
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; _ = l.Close(); _ = os.Remove(sock) }()
	say(out, "status: serving\nsocket: %s\nrules: %d\n", sock, len(rules.Rules))
	_ = srv.Serve(l)
	return 0
}

func (realEnv) PID() (int, int) { return os.Getpid(), os.Getppid() }

func (realEnv) Stdin() io.Reader { return os.Stdin }

func (realEnv) Host() string { h, _ := os.Hostname(); return h }
