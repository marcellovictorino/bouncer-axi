package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRules(t *testing.T, json string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(p, []byte(json), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Rules written with a link path (such as a Homebrew one) must match the program a request
// resolves to, and a never-list entry written with a link must still catch it.
func TestRuleAndNeverProgramsAreResolvedLikeRequests(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "sh-link")
	if err := os.Symlink("/bin/sh", link); err != nil {
		t.Fatal(err)
	}
	real, err := Resolve(link)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Load(writeRules(t, `{"rules":[{"name":"a","program":"`+link+`","args":["-c","x"],"class":"read"}],
		"never":[{"program":"`+link+`","args":["-c","rm"],"why":"no"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Find(real, []string{"-c", "x"}) == nil {
		t.Error("a rule written with a symlink must match the resolved program")
	}
	if r.NeverMatch(real, []string{"-c", "rm"}) == nil {
		t.Error("a never-list entry written with a symlink must catch the resolved program")
	}
}

// A grant is found by name, so two rules or routes sharing one would share its approval.
func TestDuplicateNamesRefused(t *testing.T) {
	cases := map[string]string{
		"two rules":      `{"rules":[{"name":"a","program":"/bin/sh","class":"read"},{"name":"a","program":"/bin/sh","class":"write"}]}`,
		"rule and route": `{"rules":[{"name":"a","program":"/bin/sh","class":"read"}],"routes":[{"name":"a","base":"https://x.example","method":"GET","path":"/v1","header":"H","secret":"secret://s","class":"read"}]}`,
	}
	for name, js := range cases {
		if _, err := Load(writeRules(t, js)); err == nil || !strings.Contains(err.Error(), "used twice") {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}
