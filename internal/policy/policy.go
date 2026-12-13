// Package policy decides what a request may do. The agent names a program and
// arguments; the rule, never the agent, names the secrets and the class
// (VISION.md G1, G2).
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Class string

const (
	Read         Class = "read"
	Write        Class = "write"
	Disclose     Class = "disclose"
	Irreversible Class = "irreversible"
)

// ReturnsOutput reports whether masked output goes back to the agent;
// disclose and irreversible classes return exit status only.
func (c Class) ReturnsOutput() bool { return c == Read || c == Write }

// Rule names one exact program by real path, an argument pattern in which
// "*" matches exactly one argument, and the folder it runs in. There is no prefix
// match, so no trailing argument can ride along, and the caller never picks the
// folder, so a relative path or a config file read from the working folder means
// the same thing on every call.
type Rule struct {
	Name    string            `json:"name"`
	Program string            `json:"program"`
	Args    []string          `json:"args"`
	Dir     string            `json:"dir"`
	Env     map[string]string `json:"env"` // environment variable -> secret reference
	Class   Class             `json:"class"`
}

// Route is one API call the relay may make: a fixed base URL, one method and a
// path pattern in which "*" matches exactly one segment. The agent never names the
// host, the header or the key, so it cannot aim the key elsewhere.
type Route struct {
	Name   string `json:"name"`
	Base   string `json:"base"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Header string `json:"header"`
	Prefix string `json:"prefix"`
	Secret string `json:"secret"`
	Class  Class  `json:"class"`
}

// Never refuses a call even with approval: a program with an argument pattern,
// or, when Program is empty, an API method and path pattern.
type Never struct {
	Program string   `json:"program"`
	Args    []string `json:"args"`
	Method  string   `json:"method"`
	Path    string   `json:"path"`
	Why     string   `json:"why"`
}

// Rules is the whole rules file.
type Rules struct {
	Rules  []Rule  `json:"rules"`
	Routes []Route `json:"routes"`
	Never  []Never `json:"never"`
}

// Grant is a standing Always allow for one app and one rule.
type Grant struct {
	ID      string    `json:"id"`
	App     string    `json:"app"`
	Rule    string    `json:"rule"`
	PerDay  int       `json:"per_day"`
	Expires time.Time `json:"expires"`
}

// MaxGrantLife is the longest a grant may last before renewal with Touch ID.
const MaxGrantLife = 90 * 24 * time.Hour

// Load reads the rules file; a missing file means no rules (deny by default).
func Load(path string) (*Rules, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Rules{}, nil
	}
	if err != nil {
		return nil, err
	}
	var r Rules
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	names := map[string]bool{}
	for i := range r.Rules {
		x := &r.Rules[i]
		if names[x.Name] {
			return nil, fmt.Errorf("rule %q: name is used twice; a grant is found by name", x.Name)
		}
		names[x.Name] = true
		if !filepath.IsAbs(x.Program) {
			return nil, fmt.Errorf("rule %q: program must be an absolute path", x.Name)
		}
		x.Program = realPath(x.Program)
		if !filepath.IsAbs(x.Dir) {
			return nil, fmt.Errorf("rule %q: dir must be the absolute path of the folder the program runs in", x.Name)
		}
		x.Dir = realPath(x.Dir)
		switch x.Class {
		case Read, Write, Disclose, Irreversible:
		default:
			return nil, fmt.Errorf("rule %q: class must be read, write, disclose or irreversible", x.Name)
		}
	}
	for _, x := range r.Routes {
		if names[x.Name] {
			return nil, fmt.Errorf("route %q: name is used twice; a grant is found by name", x.Name)
		}
		names[x.Name] = true
		if !strings.HasPrefix(x.Base, "https://") && !strings.HasPrefix(x.Base, "http://127.0.0.1") {
			return nil, fmt.Errorf("route %q: base must be https (http only for 127.0.0.1)", x.Name)
		}
		if !strings.HasPrefix(x.Path, "/") || x.Header == "" || x.Secret == "" {
			return nil, fmt.Errorf("route %q: needs a path starting with /, a header and a secret", x.Name)
		}
		switch x.Class {
		case Read, Write, Irreversible:
		default:
			return nil, fmt.Errorf("route %q: class must be read, write or irreversible (disclose would print the key)", x.Name)
		}
	}
	for i := range r.Never {
		if r.Never[i].Program != "" {
			r.Never[i].Program = realPath(r.Never[i].Program)
		}
	}
	return &r, nil
}

// realPath resolves symlinks the way a request's program is resolved, so a rule written
// with a Homebrew link path matches, and a never-list entry cannot be missed through a link.
// A path that does not resolve is kept as written; no request can resolve to it either.
func realPath(p string) string {
	if q, err := filepath.EvalSymlinks(p); err == nil {
		return q
	}
	return p
}

// Matches reports whether args fit the pattern.
func Matches(pattern, args []string) bool {
	if len(pattern) != len(args) {
		return false
	}
	for i, p := range pattern {
		if p != "*" && p != args[i] {
			return false
		}
	}
	return true
}

// Resolve canonicalises the program path so a symlink cannot stand in for a rule's program.
func Resolve(program string) (string, error) {
	if !filepath.IsAbs(program) {
		return "", errors.New("program must be an absolute path")
	}
	return filepath.EvalSymlinks(program)
}

// Never returns the matching never-list entry, if any.
func (r *Rules) NeverMatch(program string, args []string) *Never {
	for i := range r.Never {
		n := &r.Never[i]
		if n.Program != "" && n.Program == program && Matches(n.Args, args) {
			return n
		}
	}
	return nil
}

// Find returns the rule for the program and arguments.
func (r *Rules) Find(program string, args []string) *Rule {
	for i := range r.Rules {
		x := &r.Rules[i]
		if x.Program == program && Matches(x.Args, args) {
			return x
		}
	}
	return nil
}

// RuleByName looks a rule up for a grant.
func (r *Rules) RuleByName(name string) *Rule {
	for i := range r.Rules {
		if r.Rules[i].Name == name {
			return &r.Rules[i]
		}
	}
	return nil
}

// MatchPath compares a request path with a pattern segment by segment.
func MatchPath(pattern, path string) bool {
	return Matches(strings.Split(pattern, "/"), strings.Split(path, "/"))
}

// NeverRoute returns the matching never-list entry for an API call.
func (r *Rules) NeverRoute(method, path string) *Never {
	for i := range r.Never {
		n := &r.Never[i]
		if n.Program == "" && n.Path != "" && n.Method == method && MatchPath(n.Path, path) {
			return n
		}
	}
	return nil
}

// FindRoute returns the route for an API call.
func (r *Rules) FindRoute(method, path string) *Route {
	for i := range r.Routes {
		x := &r.Routes[i]
		if x.Method == method && MatchPath(x.Path, path) {
			return x
		}
	}
	return nil
}

// RouteByName looks a route up for a grant.
func (r *Rules) RouteByName(name string) *Route {
	for i := range r.Routes {
		if r.Routes[i].Name == name {
			return &r.Routes[i]
		}
	}
	return nil
}
