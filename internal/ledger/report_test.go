package ledger

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func at(daysAgo int) string { return now.AddDate(0, 0, -daysAgo).Format(time.RFC3339) }

// Hand-written ledger: this week and last week, one grant, one refusal each kind.
var fixture = []Entry{
	{TimeUTC: at(9), Decision: "allowed", Via: "free", Rule: "publish", Class: "write", App: "games", Computer: "mac-a", Reason: "old"},
	{TimeUTC: at(8), Decision: "approved", Via: "touchid", Rule: "publish", Class: "write", App: "games", Computer: "mac-a"},
	{TimeUTC: at(3), Decision: "allowed", Via: "grant:g1", Rule: "publish", Class: "write", App: "games", Computer: "mac-a", Reason: "ship alpha", Program: "POST /v1/drafts", Dir: "/work/alpha"},
	{TimeUTC: at(2), Decision: "allowed", Via: "grant:g1", Rule: "publish", Class: "write", App: "games", Computer: "mac-a", Reason: "ship alpha", Program: "POST /v1/drafts", Dir: "/work/alpha"},
	{TimeUTC: at(2), Decision: "approved", Via: "password", Rule: "publish", Class: "write", App: "games", Computer: "mac-b", Origin: "studio", Reason: "line\nbreak", LocalIP: "10.0.0.7", Program: "/usr/bin/gh", Args: []string{"release", "create"}, Dir: "/work/beta"},
	{TimeUTC: at(1), Decision: "refused", Cause: `working folder "/tmp/locked" does not exist on the broker computer`, Task: "t", App: "games"},
	{TimeUTC: at(1), Decision: "refused", Cause: "on the never-list: deletes production", Task: "cleanup", App: "games"},
	{TimeUTC: at(1), Decision: "refused", Cause: "session locked after repeated refusals", Task: "cleanup", App: "games"},
	{TimeUTC: at(1), Decision: "expired"},
	{TimeUTC: at(40), Decision: "allowed", Via: "grant:g2", Rule: "draft", Class: "write", App: "mail"},
}

var grants = []GrantInfo{
	{ID: "g1", App: "games", Rule: "publish", PerDay: 2, Expires: now.AddDate(0, 0, 30)},
	{ID: "g2", App: "mail", Rule: "draft", PerDay: 5, Expires: now.AddDate(0, 0, 60)},
	{ID: "g3", App: "mail", Rule: "send", PerDay: 1, Expires: now.AddDate(0, 0, 60)},
}

// G6: the weekly summary carries the counts and week-on-week change, so the audit needs
// no second call. Expected lines are typed from the fixture above, not computed.
func TestSummariseCountsChangesAndGrants(t *testing.T) {
	got := Summarise(fixture, now, 7, grants)
	for _, want := range []string{
		"period: last 7d (2026-11-28 to 2026-12-05 UTC)",
		"uses: 3 (previous 7d: 2, change +1)",
		"refused: 3 (never-list 1, session locked 1)",
		"expired approvals: 1",
		"rule publish: uses 3 (previous 2, change +1); class write; apps \"games\" 3; approval grant 2, password 1; computers \"mac-a\" 2, \"studio\" 1; networks 10.0.0.7 1; objects \"POST /v1/drafts\" 2, \"/usr/bin/gh release create\" 1; folders \"/work/alpha\" 2, \"/work/beta\" 1; reasons",
		`"ship alpha" 2`,
		`"line\nbreak" 1`,
		"grant g1: app \"games\"; rule publish; uses 2 this period (previous 0, change +2); last used 2026-12-03; limit 2 a day, reached on 0 days",
		"grant g2: app \"mail\"; rule draft; uses 0 this period (previous 0, change +0); last used 2026-10-26; limit 5 a day, reached on 0 days",
		"grant g3: app \"mail\"; rule send; uses 0 this period (previous 0, change +0); last used never",
		`new computers this period: "studio"`,
		`refusals by task: "cleanup (games)" 2, "t (games)" 1`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q\n%s", want, got)
		}
	}
}

// A grant that hits its daily limit is flagged for review.
func TestSummariseFlagsDailyLimitReached(t *testing.T) {
	g := []GrantInfo{{ID: "g1", App: "games", Rule: "publish", PerDay: 2, Expires: now.AddDate(0, 0, 30)}}
	e := append([]Entry{}, fixture...)
	e = append(e, Entry{TimeUTC: at(2), Decision: "allowed", Via: "grant:g1", Rule: "publish", App: "games"})
	if got := Summarise(e, now, 7, g); !strings.Contains(got, "limit 2 a day, reached on 1 days") {
		t.Errorf("limit not flagged:\n%s", got)
	}
}

// Definitive empty states: an empty ledger says 0, never blank output.
func TestSummariseEmptyLedgerSaysZero(t *testing.T) {
	got := Summarise(nil, now, 7, nil)
	for _, want := range []string{"uses: 0 (previous 7d: 0, change +0)", "refused: 0", "rules used: 0", "grants: 0", "new computers this period: none"} {
		if !strings.Contains(got, want) {
			t.Errorf("empty summary lacks %q\n%s", want, got)
		}
	}
}

// The daily limit is enforced by the broker's calendar day, so the report counts days the
// same way: two grant uses at 23:30 and 00:30 local are two days, not one, even though
// they are one UTC date.
func TestSummariseCountsGrantDaysInTheBrokersTimezone(t *testing.T) {
	zone := time.FixedZone("UTC+2", 2*3600)
	local := time.Date(2026, 12, 5, 12, 0, 0, 0, zone)
	g := []GrantInfo{{ID: "g1", App: "games", Rule: "publish", PerDay: 2, Expires: local.AddDate(0, 0, 30)}}
	e := []Entry{
		// 22:30 UTC on the 3rd is 00:30 local on the 4th; 21:30 UTC is 23:30 local on the 3rd.
		{TimeUTC: "2026-12-03T21:30:00Z", Decision: "allowed", Via: "grant:g1", Rule: "publish", App: "games"},
		{TimeUTC: "2026-12-03T22:30:00Z", Decision: "allowed", Via: "grant:g1", Rule: "publish", App: "games"},
	}
	got := Summarise(e, local, 7, g)
	if !strings.Contains(got, "reached on 0 days") || !strings.Contains(got, "last used 2026-12-04") {
		t.Errorf("uses must fall on two local days:\n%s", got)
	}
}

// The audit asks for the change from last week per grant, so the grant line carries it.
func TestSummariseGrantLineCarriesWeekOnWeekChange(t *testing.T) {
	g := []GrantInfo{{ID: "g1", App: "games", Rule: "publish", PerDay: 5, Expires: now.AddDate(0, 0, 30)}}
	e := []Entry{
		{TimeUTC: at(10), Decision: "allowed", Via: "grant:g1", Rule: "publish", App: "games"},
		{TimeUTC: at(9), Decision: "allowed", Via: "grant:g1", Rule: "publish", App: "games"},
		{TimeUTC: at(1), Decision: "allowed", Via: "grant:g1", Rule: "publish", App: "games"},
	}
	if got := Summarise(e, now, 7, g); !strings.Contains(got, "uses 1 this period (previous 2, change -1)") {
		t.Errorf("grant change missing:\n%s", got)
	}
}

// A caller-chosen name with a newline must not start a line of its own in the report the
// audit reads.
func TestSummariseQuotesCallerNames(t *testing.T) {
	e := []Entry{
		{TimeUTC: at(1), Decision: "allowed", Via: "free", Rule: "r", App: "x\nrule forged: uses 99", Origin: "mac\ngrants: 9"},
		{TimeUTC: at(1), Decision: "refused", Cause: "outside any rule", Task: "t\nuses: 99", App: "a"},
	}
	for _, line := range strings.Split(Summarise(e, now, 7, nil), "\n") {
		for _, bad := range []string{"rule forged", "grants: 9", "uses: 99"} {
			if strings.HasPrefix(line, bad) {
				t.Errorf("a caller name started a report line: %q", line)
			}
		}
	}
}
