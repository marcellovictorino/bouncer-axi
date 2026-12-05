package broker

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/marcellovictorino/bouncer-axi/internal/ledger"
)

// api is the relay for use case 4: the agent names a method and a path; the broker
// picks the host, adds the key from the store and returns the masked response, so the
// key never sits in a command, its environment or its output.
func (s *Server) api(req Request) Response {
	if r := s.precheck(req); r != nil {
		return *r
	}
	if bad := badPath(req.Path); bad != "" {
		return s.refusal(req, ledger.Entry{Program: "api"}, bad, "use a plain path such as /v1/items with no query, dots or encoded characters")
	}
	label := req.Method + " " + req.Path
	if n := s.cfg.Rules.NeverRoute(req.Method, req.Path); n != nil {
		return s.refusal(req, ledger.Entry{Program: label, Class: "never"}, "on the never-list: "+n.Why, "no route; ask the owner to do this by hand")
	}
	route := s.cfg.Rules.FindRoute(req.Method, req.Path)
	if route == nil {
		return s.refusal(req, ledger.Entry{Program: label}, "outside any route", "ask the owner to add a route for this exact call")
	}
	act := &action{name: route.Name, class: route.Class, refs: []string{route.Secret}, label: label}
	act.exec = func(ctx context.Context, values map[string]string) (string, int) {
		hr, err := http.NewRequestWithContext(ctx, route.Method, route.Base+req.Path, strings.NewReader(req.Body))
		if err != nil {
			return err.Error(), 1
		}
		hr.Header.Set(route.Header, route.Prefix+values[route.Secret])
		if req.Body != "" {
			hr.Header.Set("Content-Type", "application/json")
		}
		c := &http.Client{Timeout: s.cfg.RunTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Do(hr)
		if err != nil {
			return "request failed: " + err.Error(), 1
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		code := 0
		if resp.StatusCode >= 400 {
			code = 1
		}
		return fmt.Sprintf("HTTP %d\n%s", resp.StatusCode, body), code
	}
	return s.proceed(req, act, ledger.Entry{Program: label})
}

// badPath rejects anything that could make a path pattern match something else on the server.
func badPath(p string) string {
	switch {
	case !strings.HasPrefix(p, "/"):
		return "path must start with /"
	case strings.ContainsAny(p, "?#%\\"):
		return "path has a query, encoding or backslash"
	}
	// Servers normalise ".", ".." and empty segments, so a "*" in a route could otherwise
	// match a segment that reaches a different path than the one the pattern names.
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "path has an empty or dot segment"
		}
	}
	return ""
}
