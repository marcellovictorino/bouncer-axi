package broker

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/marcellovictorino/bouncer-axi/internal/policy"
)

// apiServer is a stand-in for a provider: it records the key header it was sent and echoes
// it back, the way a misbehaving API (or an error page) could.
func apiServer(t *testing.T) (*httptest.Server, func() string) {
	t.Helper()
	var mu sync.Mutex
	got := ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Get("Authorization")
		mu.Unlock()
		_, _ = w.Write([]byte("you sent " + r.Header.Get("Authorization") + " to " + r.Method + " " + r.URL.Path))
	}))
	t.Cleanup(ts.Close)
	return ts, func() string { mu.Lock(); defer mu.Unlock(); return got }
}

func withRoutes(s *Server, base string) {
	s.cfg.Rules.Routes = []policy.Route{
		{Name: "drafts-read", Base: base, Method: "GET", Path: "/v1/drafts/*", Header: "Authorization", Prefix: "Bearer ", Secret: "secret://t", Class: policy.Read},
		{Name: "draft-create", Base: base, Method: "POST", Path: "/v1/drafts", Header: "Authorization", Prefix: "Bearer ", Secret: "secret://t", Class: policy.Write},
	}
	s.cfg.Rules.Never = append(s.cfg.Rules.Never, policy.Never{Method: "POST", Path: "/v1/send", Why: "sends email"})
}

func apiReq(method, path string) Request {
	return Request{Op: "api", Session: "s1", App: "mail", Task: "draft", Method: method, Path: path, Reason: "test"}
}

// Use case 4: the relay adds the key itself, so the agent never holds it, and a key echoed
// back by the provider is masked in the response.
func TestRelayAddsKeyAndMasksEcho(t *testing.T) {
	ts, header := apiServer(t)
	s, _ := newServer(t, &scripted{}, nil)
	withRoutes(s, ts.URL)
	r := s.Do(apiReq("GET", "/v1/drafts/42"))
	if r.Status != StatusDone || header() != "Bearer "+secret {
		t.Fatalf("resp=%+v header=%q", r, header())
	}
	if strings.Contains(r.Output, secret) || !strings.Contains(r.Output, "[masked]") {
		t.Errorf("response leaks the key: %q", r.Output)
	}
}

// Grants and approval cover the exact route: only the named method and path run, and the
// look-alike send route is refused outright.
func TestRelayHoldsCallToItsRoute(t *testing.T) {
	ts, _ := apiServer(t)
	s, _ := newServer(t, &scripted{}, nil)
	withRoutes(s, ts.URL)
	cases := []struct {
		method, path, cause string
	}{
		{"POST", "/v1/send", "never-list"},
		{"GET", "/v1/send", "outside any route"}, // the never entry is for POST only
		{"DELETE", "/v1/drafts/42", "outside any route"},
		{"GET", "/v1/drafts/42/extra", "outside any route"},
		{"GET", "/v1/drafts/../send", "dot segment"},
		{"GET", "/v1/drafts/.", "dot segment"},
		{"GET", "/v1/drafts/", "empty or dot segment"},
		{"GET", "/v1//drafts/1", "empty or dot segment"},
		{"GET", "/v1/drafts/%2e%2e/send", "encoding"},
		{"GET", "/v1/drafts/1?x=1", "query"},
	}
	for _, c := range cases {
		if r := s.Do(apiReq(c.method, c.path)); r.Status != StatusRefused || !strings.Contains(r.Cause, c.cause) {
			t.Errorf("%s %s: %+v", c.method, c.path, r)
		}
		s.mu.Lock()
		s.sess["s1"] = &session{} // keep the denial budget out of this table
		s.mu.Unlock()
	}
}

// A write route asks like any write; a grant for its route lets it run free.
func TestRelayWriteAsksThenGrantRunsFree(t *testing.T) {
	ts, _ := apiServer(t)
	ap := &scripted{answers: []bool{true, true}}
	s, _ := newServer(t, ap, nil)
	withRoutes(s, ts.URL)
	p := s.Do(apiReq("POST", "/v1/drafts"))
	if p.Status != StatusPending {
		t.Fatalf("%+v", p)
	}
	if r := s.Do(Request{Op: "wait", ID: p.ID, WaitSec: 5}); r.Status != StatusDone {
		t.Fatalf("%+v", r)
	}
	if g := s.Do(Request{Op: "grant", App: "mail", Rule: "draft-create"}); g.Status != StatusDone {
		t.Fatalf("grant: %+v", g)
	}
	if r := s.Do(apiReq("POST", "/v1/drafts")); r.Status != StatusDone {
		t.Errorf("a grant for the route should run free: %+v", r)
	}
	if ap.shown[0].Program != "POST /v1/drafts" {
		t.Errorf("prompt should name the method and path: %+v", ap.shown[0])
	}
}

// The body decides what a write does, so the owner sees it, and a long one is cut with a marker.
func TestRelayPromptShowsBody(t *testing.T) {
	ts, _ := apiServer(t)
	ap := &scripted{answers: []bool{false, false}}
	s, _ := newServer(t, ap, nil)
	withRoutes(s, ts.URL)
	r := apiReq("POST", "/v1/drafts")
	r.Body = `{"to":"boss@example.com"}`
	p := s.Do(r)
	s.Do(Request{Op: "wait", ID: p.ID, WaitSec: 5})
	r.Body = strings.Repeat("x", 5000)
	p = s.Do(r)
	s.Do(Request{Op: "wait", ID: p.ID, WaitSec: 5})
	if got := strings.Join(ap.shown[0].Args, "|"); !strings.Contains(got, `boss@example.com`) {
		t.Errorf("body missing from prompt: %q", got)
	}
	if got := strings.Join(ap.shown[1].Args, "|"); !strings.Contains(got, "truncated, 5000 bytes") || len(got) > 800 {
		t.Errorf("long body must be cut with a marker: len=%d", len(got))
	}
}
