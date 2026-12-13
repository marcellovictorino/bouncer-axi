package broker

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// Request is one newline-terminated JSON message from the command line.
// Session, App and Task describe the caller; today they come from the
// launcher's environment and are not verified (see README).
type Request struct {
	Op      string   `json:"op"` // run, api, wait, grant, revoke, unlock, status, report
	Session string   `json:"session,omitempty"`
	App     string   `json:"app,omitempty"`
	Task    string   `json:"task,omitempty"`
	Program string   `json:"program,omitempty"`
	Args    []string `json:"args,omitempty"`
	Dir     string   `json:"dir,omitempty"` // the caller's working folder, for the ledger only; a program runs in its rule's folder
	Reason  string   `json:"reason,omitempty"`
	Method  string   `json:"method,omitempty"`
	Path    string   `json:"path,omitempty"`
	Body    string   `json:"body,omitempty"`
	ID      string   `json:"id,omitempty"`
	Rule    string   `json:"rule,omitempty"`
	PerDay  int      `json:"per_day,omitempty"`
	Days    int      `json:"days,omitempty"`
	WaitSec int      `json:"wait_sec,omitempty"`
	PID     int      `json:"pid,omitempty"`
	PPID    int      `json:"ppid,omitempty"`
	// Origin names the computer the command ran on. Over an SSH-forwarded socket this is
	// the second computer; the client reports it, so it is a label, not proof.
	Origin string `json:"origin,omitempty"`
	// SSHConn is the client's SSH_CONNECTION as it reports it: client and server address and port.
	SSHConn string `json:"ssh_conn,omitempty"`
}

// Response statuses.
const (
	StatusDone    = "done"
	StatusPending = "pending"
	StatusRefused = "refused"
	StatusExpired = "expired"
	StatusError   = "error"
)

// Response is the broker's single reply. Refusals name their cause and next step.
type Response struct {
	Status string            `json:"status"`
	ID     string            `json:"id,omitempty"`
	Exit   int               `json:"exit"`
	Output string            `json:"output,omitempty"`
	Cause  string            `json:"cause,omitempty"`
	Next   string            `json:"next,omitempty"`
	Data   map[string]string `json:"data,omitempty"`
}

// Call sends one request to the broker socket and reads the reply.
func Call(socket string, req Request, timeout time.Duration) (Response, error) {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return Response{}, fmt.Errorf("broker not running at %s", socket)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Response{}, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return Response{}, err
	}
	var r Response
	return r, json.Unmarshal(line, &r)
}
