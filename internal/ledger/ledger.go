// Package ledger is the append-only record of every secret use (VISION.md G3).
// Callers append before releasing a value; if Append fails the release must not happen.
package ledger

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// CauseSessionLocked is the cause of a refusal made because the session is locked; the
// report counts locks by this prefix, so a folder or task name containing "locked" cannot
// be mistaken for one.
const CauseSessionLocked = "session locked after repeated refusals"

// Entry is one ledger line. It never holds a secret value, only names.
type Entry struct {
	Time        string   `json:"time"`
	TimeUTC     string   `json:"time_utc"`
	Seq         int64    `json:"seq"`
	Session     string   `json:"session"`
	App         string   `json:"app"`
	Task        string   `json:"task,omitempty"`
	Dir         string   `json:"dir,omitempty"` // the folder the caller asked from, as it reports it; a program runs in its rule's folder
	Program     string   `json:"program,omitempty"`
	Args        []string `json:"args,omitempty"`
	Secrets     []string `json:"secrets,omitempty"`
	Rule        string   `json:"rule,omitempty"`
	Class       string   `json:"class,omitempty"`
	Decision    string   `json:"decision"`
	Via         string   `json:"via,omitempty"` // free, grant:<id>, touchid, password
	Reason      string   `json:"reason,omitempty"`
	Cause       string   `json:"cause,omitempty"`
	Result      string   `json:"result,omitempty"`
	Executor    string   `json:"executor,omitempty"`
	PID         int      `json:"pid,omitempty"`
	PPID        int      `json:"ppid,omitempty"`
	Computer    string   `json:"computer,omitempty"`
	Origin      string   `json:"origin,omitempty"`   // computer that asked, as the command reports it; programs always run on the broker's computer
	SSHConn     string   `json:"ssh_conn,omitempty"` // SSH_CONNECTION of the asking session, as reported
	OS          string   `json:"os,omitempty"`
	Version     string   `json:"broker_version,omitempty"`
	LocalIP     string   `json:"local_ip,omitempty"`
	Network     string   `json:"network,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

// Ledger appends JSON lines to one file.
type Ledger struct {
	mu   sync.Mutex
	path string
	seq  int64
	// Now stamps each line; nil means time.Now. The broker sets its own clock here, since
	// a grant's daily limit counts lines by these stamps against that clock's day.
	Now func() time.Time
}

// Open creates the file with owner-only permissions if missing.
func Open(path string) (*Ledger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ledger: %w", err)
	}
	defer func() { _ = f.Close() }()
	entries, err := readAll(path)
	if err != nil {
		return nil, err
	}
	return &Ledger{path: path, seq: int64(len(entries))}, nil
}

// Append stamps and writes one line, syncing before it returns.
func (l *Ledger) Append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	e.Time = now.Format(time.RFC3339)
	e.TimeUTC = now.UTC().Format(time.RFC3339)
	e.Seq = l.seq + 1
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("ledger unwritable: %w", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("ledger unwritable: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("ledger unwritable: %w", err)
	}
	l.seq++
	return nil
}

// Read returns every entry, for counting daily grant uses and the summary.
func (l *Ledger) Read() ([]Entry, error) { return readAll(l.path) }

func readAll(path string) ([]Entry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Entry
	start := 0
	for i, c := range b {
		if c != '\n' {
			continue
		}
		var e Entry
		if err := json.Unmarshal(b[start:i], &e); err != nil {
			return nil, fmt.Errorf("ledger line %d: %w", len(out)+1, err)
		}
		out = append(out, e)
		start = i + 1
	}
	return out, nil
}
