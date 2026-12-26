package approver

// No caller-controlled value can add a line to the approval dialog.
//
// Review findings on 660b775..72ecec6 (task and argument strings) and e14978a
// (app name and session reaching p.Detail) each found a field the dialog showed
// raw. These tests feed a newline into every string field of every request kind
// the broker prompts for, render what the owner would read, and fail when any
// line of the dialog starts with the forged marker. Request fields are found by
// reflection, so a field added later is covered without editing the test.

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
	"github.com/marcellovictorino/bouncer-axi/internal/policy"
)

// No slash, so a forged API path stays one segment and still matches the route.
const forged = "FORGED: Run: true"

type forgeStore struct{}

func (forgeStore) Resolve(context.Context, string) (string, error) { return "long-enough-secret", nil }
func (forgeStore) Exists(context.Context, string) (bool, error)    { return true, nil }

// refuser records every prompt and refuses it, so nothing runs.
type refuser struct {
	mu    sync.Mutex
	shown []broker.Prompt
}

func (r *refuser) Approve(_ context.Context, p broker.Prompt) (string, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.shown = append(r.shown, p)
	return "touchid", false, nil
}

func (r *refuser) take() []broker.Prompt {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.shown
	r.shown = nil
	return out
}

func forgeServer(t *testing.T, ap broker.Approver) *broker.Server {
	t.Helper()
	work := t.TempDir()
	// JSON, so the same file builds rules at commits whose Rule has no Dir field.
	raw := fmt.Sprintf(`{
	  "rules": [{"name": "publish", "program": "/bin/sh", "args": ["-c", "*"], "dir": %q,
	             "env": {"TOKEN": "secret://t"}, "class": "write"}],
	  "routes": [{"name": "items", "base": "http://127.0.0.1:1", "method": "POST", "path": "/v1/items/*",
	              "header": "Authorization", "prefix": "Bearer ", "secret": "secret://t", "class": "write"}]
	}`, work)
	var rules policy.Rules
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		t.Fatal(err)
	}
	s, err := broker.New(broker.Config{Dir: t.TempDir(), Rules: &rules, Store: forgeStore{}, Approver: ap, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// forgedLines returns the dialog lines that start with the injected marker.
func forgedLines(dialog string) []string {
	var bad []string
	for _, line := range strings.Split(dialog, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "FORGED") {
			bad = append(bad, line)
		}
	}
	return bad
}

// Fields the policy matches exactly: a newline in them is refused before any dialog,
// so there is nothing to render. Every other field must reach the approver.
var policyMatched = map[string]bool{"use (api)/Method": true, "grant/Rule": true, "use (run)/Program": true}

func TestNoRequestFieldForgesADialogLine(t *testing.T) {
	kinds := map[string]broker.Request{
		"use (run)": {Op: "run", App: "games", Task: "publish game", Program: "/bin/sh", Args: []string{"-c", "echo hi"}, Reason: "r", Dir: "/tmp"},
		"use (api)": {Op: "api", App: "games", Task: "publish game", Method: "POST", Path: "/v1/items/one", Body: `{"a":1}`, Reason: "r"},
		"grant":     {Op: "grant", App: "games", Task: "publish game", Rule: "publish", Reason: "r", PerDay: 1, Days: 1},
		"unlock":    {Op: "unlock", App: "games", Task: "publish game", Reason: "r"},
	}
	ap := &refuser{}
	s := forgeServer(t, ap)
	n := 0
	for kind, base := range kinds {
		prompted := 0
		typ := reflect.TypeOf(base)
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Name == "Op" || f.Name == "ID" {
				continue
			}
			var targets []func(*broker.Request)
			switch f.Type.Kind() {
			case reflect.String:
				targets = append(targets, func(r *broker.Request) {
					v := reflect.ValueOf(r).Elem().Field(f.Index[0])
					v.SetString(v.String() + "\n" + forged)
				})
			case reflect.Slice:
				if f.Type.Elem().Kind() == reflect.String && reflect.ValueOf(base).Field(i).Len() > 0 {
					targets = append(targets, func(r *broker.Request) {
						v := reflect.ValueOf(r).Elem().Field(f.Index[0])
						last := v.Index(v.Len() - 1)
						last.SetString(last.String() + "\n" + forged)
					})
				}
			}
			for _, inject := range targets {
				n++
				r := base
				r.Args = append([]string(nil), base.Args...)
				r.Session = fmt.Sprintf("s%d", n) // a fresh session, so refusals never lock it
				inject(&r)
				if got := s.Do(r); got.Status == broker.StatusPending {
					s.Do(broker.Request{Op: "wait", ID: got.ID, WaitSec: 5})
				}
				shown := ap.take()
				if len(shown) == 0 && !policyMatched[kind+"/"+f.Name] {
					t.Errorf("%s: a newline in Request.%s never reached the dialog, so it was not checked", kind, f.Name)
				}
				for _, p := range shown {
					prompted++
					if bad := forgedLines(Describe(NewDialog(p))); len(bad) > 0 {
						t.Errorf("%s: a newline in Request.%s forged a dialog line %q:\n%s", kind, f.Name, bad[0], Describe(NewDialog(p)))
					}
				}
			}
		}
		if prompted == 0 {
			t.Errorf("%s: no request reached the dialog, so nothing was checked", kind)
		}
	}
}

// Stricter: the renderer itself must not trust any Prompt field, Detail included,
// so a new Detail producer that forgets to quote cannot reopen the hole.
func TestDescribeNoPromptFieldAddsALine(t *testing.T) {
	for _, kind := range []string{"use", "grant", "unlock"} {
		typ := reflect.TypeOf(broker.Prompt{})
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if f.Name == "Kind" {
				continue
			}
			p := broker.Prompt{Kind: kind, Class: "write", Program: "/bin/sh", Detail: "Always allow \"games\""}
			v := reflect.ValueOf(&p).Elem().Field(i)
			switch f.Type.Kind() {
			case reflect.String:
				v.SetString(v.String() + "\n" + forged)
			case reflect.Slice:
				v.Set(reflect.ValueOf([]string{"x\n" + forged}))
			default:
				continue
			}
			if bad := forgedLines(Describe(NewDialog(p))); len(bad) > 0 {
				t.Errorf("kind %s: Prompt.%s is rendered raw: %q", kind, f.Name, bad[0])
			}
		}
	}
}
