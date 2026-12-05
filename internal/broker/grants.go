package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/marcellovictorino/bouncer-axi/internal/ledger"
	"github.com/marcellovictorino/bouncer-axi/internal/policy"
)

// DefaultPerDay is the daily use limit of a grant when none is given.
const DefaultPerDay = 20

// usableGrant returns the grant for this app and rule if it is unexpired and
// under its daily limit; otherwise the use needs Touch ID.
func (s *Server) usableGrant(app, rule string) *policy.Grant {
	s.mu.Lock()
	var g *policy.Grant
	for i := range s.grants {
		x := &s.grants[i]
		if x.App == app && x.Rule == rule && s.cfg.Now().Before(x.Expires) {
			cp := *x
			g = &cp
			break
		}
	}
	s.mu.Unlock()
	if g == nil || app == "" {
		return nil
	}
	entries, err := s.led.Read()
	if err != nil {
		return nil
	}
	y, m, d := s.cfg.Now().Date()
	used := 0
	for _, e := range entries {
		if e.Via != "grant:"+g.ID || e.Decision != "allowed" {
			continue
		}
		t, err := time.Parse(time.RFC3339, e.Time)
		if err != nil {
			continue
		}
		ty, tm, td := t.In(s.cfg.Now().Location()).Date()
		if ty == y && tm == m && td == d {
			used++
		}
	}
	if used >= g.PerDay {
		return nil
	}
	return g
}

func (s *Server) saveGrants() error {
	b, err := json.MarshalIndent(s.grants, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.cfg.Dir, "grants.json"), b, 0o600)
}

// grant creates or renews a standing grant. Only an approved prompt creates one,
// so an agent cannot make its own. Renewing an existing grant is a repeat-safe success.
func (s *Server) grant(req Request) Response {
	if req.App == "" || req.Rule == "" {
		return Response{Status: StatusError, Exit: 2, Cause: "grant needs --app and --rule", Next: "bouncer-axi grant --app <app> --rule <rule> --days 90"}
	}
	name, class, program, args, refs, ok := s.grantTarget(req.Rule)
	if !ok {
		return Response{Status: StatusError, Exit: 1, Cause: "no rule or route named " + req.Rule, Next: "run bouncer-axi status to list them"}
	}
	if class == policy.Read || class == policy.Disclose {
		return Response{Status: StatusError, Exit: 1, Cause: "class " + string(class) + " needs no grant or never has one", Next: "grants cover write and irreversible rules"}
	}
	days := req.Days
	if days == 0 || time.Duration(days)*24*time.Hour > policy.MaxGrantLife {
		days = int(policy.MaxGrantLife / (24 * time.Hour))
	}
	perDay := req.PerDay
	if perDay == 0 {
		perDay = DefaultPerDay
	}
	method, ok, err := s.cfg.Approver.Approve(context.Background(), Prompt{
		Kind: "grant", App: req.App, Task: req.Task, Class: string(class), Program: program, Args: args,
		Secrets: refs, Origin: req.Origin, Detail: fmt.Sprintf("Always allow %q for %d uses a day, %d days", req.App, perDay, days),
	})
	base := ledger.Entry{Rule: name, Class: string(class), Secrets: refs, Program: program}
	if err != nil || !ok {
		base.Decision, base.Cause = "refused", "grant not approved"
		if lerr := s.led.Append(s.entry(req, base)); lerr != nil {
			return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable; nothing changed"}
		}
		return refuse("grant not approved", "the owner approves with Touch ID")
	}
	base.Decision, base.Via, base.Result = "grant-created", method, fmt.Sprintf("per_day=%d days=%d", perDay, days)
	if err := s.led.Append(s.entry(req, base)); err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable; nothing changed"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := policy.Grant{ID: newID(), App: req.App, Rule: name, PerDay: perDay, Expires: s.cfg.Now().Add(time.Duration(days) * 24 * time.Hour)}
	replaced := false
	for i := range s.grants {
		if s.grants[i].App == req.App && s.grants[i].Rule == name {
			g.ID = s.grants[i].ID
			s.grants[i] = g
			replaced = true
		}
	}
	if !replaced {
		s.grants = append(s.grants, g)
	}
	if err := s.saveGrants(); err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "could not save grants: " + err.Error()}
	}
	return Response{Status: StatusDone, Data: map[string]string{"grant": g.ID, "expires": g.Expires.Format(time.RFC3339), "per_day": strconv.Itoa(perDay)}}
}

// revoke removes a grant; removing a missing grant is a silent success, and
// removing needs no Touch ID because it only narrows access.
func (s *Server) revoke(req Request) Response {
	s.mu.Lock()
	n := 0
	for _, g := range s.grants {
		if g.App == req.App && g.Rule == req.Rule {
			continue
		}
		s.grants[n] = g
		n++
	}
	removed := len(s.grants) - n
	s.grants = s.grants[:n]
	err := s.saveGrants()
	s.mu.Unlock()
	if err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "could not save grants: " + err.Error()}
	}
	if removed > 0 {
		if err := s.led.Append(s.entry(req, ledger.Entry{Rule: req.Rule, Decision: "grant-revoked"})); err != nil {
			return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable"}
		}
	}
	return Response{Status: StatusDone, Data: map[string]string{"removed": strconv.Itoa(removed)}}
}

// unlock needs the owner's approval; only that clears a lock.
func (s *Server) unlock(req Request) Response {
	method, ok, err := s.cfg.Approver.Approve(context.Background(), Prompt{Kind: "unlock", App: req.App, Origin: req.Origin, Detail: fmt.Sprintf("Unlock session %q", req.Session)})
	if err != nil || !ok {
		return refuse("unlock not approved", "the owner approves with Touch ID")
	}
	s.mu.Lock()
	*s.session(req.Session) = session{}
	s.mu.Unlock()
	if err := s.led.Append(s.entry(req, ledger.Entry{Decision: "unlocked", Via: method})); err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "ledger unwritable"}
	}
	return Response{Status: StatusDone}
}

// status prints counts with definite empty states.
func (s *Server) status(req Request) Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.session(req.Session)
	locked := "no"
	if ss.locked {
		locked = "yes"
	}
	// Only grants that can still be used: expired ones are never pruned, and a caller
	// that names its app sees only its own.
	active := 0
	for _, g := range s.grants {
		if s.cfg.Now().Before(g.Expires) && (req.App == "" || g.App == req.App) {
			active++
		}
	}
	return Response{Status: StatusDone, Data: map[string]string{
		"grants":   strconv.Itoa(active),
		"rules":    strconv.Itoa(len(s.cfg.Rules.Rules)),
		"routes":   strconv.Itoa(len(s.cfg.Rules.Routes)),
		"never":    strconv.Itoa(len(s.cfg.Rules.Never)),
		"locked":   locked,
		"refusals": strconv.Itoa(ss.total),
	}}
}

// grantTarget finds the exec rule or API route a grant would cover.
func (s *Server) grantTarget(name string) (n string, c policy.Class, program string, args []string, refs []string, ok bool) {
	if r := s.cfg.Rules.RuleByName(name); r != nil {
		return r.Name, r.Class, r.Program, r.Args, secretRefs(r), true
	}
	if r := s.cfg.Rules.RouteByName(name); r != nil {
		return r.Name, r.Class, r.Method + " " + r.Base + r.Path, nil, []string{r.Secret}, true
	}
	return "", "", "", nil, nil, false
}

// report is the weekly summary. It reads the ledger and answers with counts only, never a
// value, and needs no approval: it changes nothing. Req.Days is the period in days.
func (s *Server) report(req Request) Response {
	days := req.Days
	if days <= 0 || days > 366 {
		return Response{Status: StatusError, Exit: 2, Cause: "period must be 1 to 366 days", Next: "report --since 7d"}
	}
	entries, err := s.led.Read()
	if err != nil {
		return Response{Status: StatusError, Exit: 1, Cause: "ledger unreadable: " + err.Error(), Next: "the owner checks the ledger file"}
	}
	s.mu.Lock()
	infos := make([]ledger.GrantInfo, 0, len(s.grants))
	for _, g := range s.grants {
		infos = append(infos, ledger.GrantInfo{ID: g.ID, App: g.App, Rule: g.Rule, PerDay: g.PerDay, Expires: g.Expires})
	}
	s.mu.Unlock()
	return Response{Status: StatusDone, Output: ledger.Summarise(entries, s.cfg.Now(), days, infos)}
}
