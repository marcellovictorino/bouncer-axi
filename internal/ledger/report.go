package ledger

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// GrantInfo is what the report needs to know about a standing grant.
type GrantInfo struct {
	ID, App, Rule string
	PerDay        int
	Expires       time.Time
}

type ruleAgg struct {
	uses, prev int
	class      string
	apps       map[string]int
	via        map[string]int
	computers  map[string]int
	ips        map[string]int
	reasons    map[string]int
	objects    map[string]int
	folders    map[string]int
}

func newAgg() *ruleAgg {
	return &ruleAgg{apps: map[string]int{}, via: map[string]int{}, computers: map[string]int{}, ips: map[string]int{}, reasons: map[string]int{}, objects: map[string]int{}, folders: map[string]int{}}
}

// Summarise is the weekly summary: counts, week-on-week change, routes, reasons,
// approval methods, computers and networks, and each grant's use. It carries no secret
// value because the ledger holds none, and it reads every period from one place so the
// audit needs no second call. Empty periods say so in numbers, never blank output.
func Summarise(entries []Entry, now time.Time, days int, grants []GrantInfo) string {
	end := now.UTC()
	start := end.AddDate(0, 0, -days)
	prevStart := start.AddDate(0, 0, -days)

	byRule := map[string]*ruleAgg{}
	agg := func(name string) *ruleAgg {
		if byRule[name] == nil {
			byRule[name] = newAgg()
		}
		return byRule[name]
	}
	var uses, prevUses, refused, expired, locks, never int
	refusalTasks := map[string]int{}
	seenBefore := map[string]bool{}
	periodComputers := map[string]bool{}
	grantUses := map[string]map[string]int{} // grant id -> UTC day -> uses
	grantLast := map[string]string{}
	grantPrev := map[string]int{}
	local := now.Location() // the broker enforces the daily limit by its own calendar day

	for _, e := range entries {
		t, err := time.Parse(time.RFC3339, e.TimeUTC)
		if err != nil {
			continue
		}
		computer := e.Origin
		if computer == "" {
			computer = e.Computer
		}
		inPeriod := !t.Before(start) && !t.After(end)
		inPrev := !t.Before(prevStart) && t.Before(start)
		if t.Before(start) && computer != "" {
			seenBefore[computer] = true
		}
		isUse := (e.Decision == "allowed" || e.Decision == "approved") && e.Rule != ""
		if isUse && strings.HasPrefix(e.Via, "grant:") {
			id := strings.TrimPrefix(e.Via, "grant:")
			if inPeriod {
				if grantUses[id] == nil {
					grantUses[id] = map[string]int{}
				}
				grantUses[id][t.In(local).Format("2006-01-02")]++
			}
			if inPrev {
				grantPrev[id]++
			}
			if d := t.In(local).Format("2006-01-02"); d > grantLast[id] {
				grantLast[id] = d
			}
		}
		switch {
		case inPrev && isUse:
			prevUses++
			agg(e.Rule).prev++
		case inPeriod && isUse:
			uses++
			a := agg(e.Rule)
			a.uses++
			a.class = e.Class
			a.apps[e.App]++
			a.via[viaName(e.Via)]++
			if computer != "" {
				a.computers[computer]++
				periodComputers[computer] = true
			}
			if e.LocalIP != "" {
				a.ips[e.LocalIP]++
			}
			if obj := objectOf(e); obj != "" {
				a.objects[obj]++
			}
			if e.Dir != "" {
				a.folders[e.Dir]++
			}
			if e.Reason != "" {
				a.reasons[e.Reason]++
			}
		case inPeriod && e.Decision == "refused":
			refused++
			switch {
			case strings.HasPrefix(e.Cause, "on the never-list"):
				never++
			case strings.HasPrefix(e.Cause, CauseSessionLocked):
				locks++
			}
			task := e.Task
			if task == "" {
				task = "no task"
			}
			refusalTasks[task+" ("+e.App+")"]++
		case inPeriod && e.Decision == "expired":
			expired++
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "period: last %dd (%s to %s UTC)\n", days, start.Format("2006-01-02"), end.Format("2006-01-02"))
	fmt.Fprintf(&b, "uses: %d (previous %dd: %d, change %+d)\n", uses, days, prevUses, uses-prevUses)
	fmt.Fprintf(&b, "refused: %d (never-list %d, session locked %d)\n", refused, never, locks)
	fmt.Fprintf(&b, "expired approvals: %d\n", expired)

	names := make([]string, 0, len(byRule))
	for n, a := range byRule {
		if a.uses > 0 || a.prev > 0 {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	fmt.Fprintf(&b, "rules used: %d\n", len(names))
	for _, n := range names {
		a := byRule[n]
		fmt.Fprintf(&b, "rule %s: uses %d (previous %d, change %+d); class %s; apps %s; approval %s; computers %s; networks %s; objects %s; folders %s; reasons %s\n",
			n, a.uses, a.prev, a.uses-a.prev, orNone(a.class), quotedCounts(a.apps), counts(a.via), quotedCounts(a.computers), counts(a.ips), quotedCounts(a.objects), quotedCounts(a.folders), reasons(a.reasons))
	}

	sort.Slice(grants, func(i, j int) bool { return grants[i].ID < grants[j].ID })
	fmt.Fprintf(&b, "grants: %d\n", len(grants))
	for _, g := range grants {
		total, hit := 0, 0
		for _, n := range grantUses[g.ID] {
			total += n
			if g.PerDay > 0 && n >= g.PerDay {
				hit++
			}
		}
		last := grantLast[g.ID]
		if last == "" {
			last = "never"
		}
		fmt.Fprintf(&b, "grant %s: app %s; rule %s; uses %d this period (previous %d, change %+d); last used %s; limit %d a day, reached on %d days; expires %s\n",
			g.ID, strconv.Quote(g.App), g.Rule, total, grantPrev[g.ID], total-grantPrev[g.ID], last, g.PerDay, hit, g.Expires.UTC().Format("2006-01-02"))
	}

	var fresh []string
	for c := range periodComputers {
		if !seenBefore[c] {
			fresh = append(fresh, c)
		}
	}
	sort.Strings(fresh)
	if len(seenBefore) == 0 {
		fresh = nil // no earlier history to compare with, so nothing is "new"
	}
	fmt.Fprintf(&b, "new computers this period: %s\n", orNone(strings.Join(quoteAll(fresh), ", ")))
	fmt.Fprintf(&b, "refusals by task: %s\n", quotedCounts(refusalTasks))
	return b.String()
}

// objectOf is what a use touched: the API method and path, or the program with its arguments.
func objectOf(e Entry) string {
	return strings.TrimSpace(e.Program + " " + strings.Join(e.Args, " "))
}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = strconv.Quote(v)
	}
	return out
}

// quotedCounts is counts with each key quoted, for names a caller chose (app, task,
// computer, arguments, folder): a newline in one cannot start a forged report line.
func quotedCounts(m map[string]int) string {
	q := make(map[string]int, len(m))
	for k, v := range m {
		q[strconv.Quote(k)] += v
	}
	return counts(q)
}

func viaName(v string) string {
	if strings.HasPrefix(v, "grant:") {
		return "grant"
	}
	return v
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func counts(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + " " + strconv.Itoa(m[k])
	}
	return strings.Join(parts, ", ")
}

// reasons lists the most common stated reasons, quoted so a newline in one cannot add a line.
func reasons(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > 5 {
		keys = keys[:5]
	}
	parts := make([]string, len(keys))
	for i, k := range keys {
		r := []rune(k)
		if len(r) > 80 {
			k = string(r[:80]) + "..."
		}
		parts[i] = strconv.Quote(k) + " " + strconv.Itoa(m[keys[i]])
	}
	return strings.Join(parts, "; ")
}
