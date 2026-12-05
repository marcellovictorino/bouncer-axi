#!/bin/sh
# B3 through the real binary: install the hooks into a scratch settings file, feed the
# hooks real Claude Code event JSON, and read the session context from a running broker.
set -e
d=$(mktemp -d); trap 'kill $pid 2>/dev/null; rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/home"
printf '#!/bin/sh\nprintf "%%s" "x"\n' > "$d/bin/op"; chmod +x "$d/bin/op"
echo '{"rules":[],"never":[]}' > "$d/home/rules.json"; echo '{}' > "$d/home/secrets.json"
go build -o "$d/bouncer-axi" ./cmd/bouncer-axi
b="$d/bouncer-axi"
echo '{"model":"opus"}' > "$d/settings.json"
"$b" setup --settings "$d/settings.json" --command "$b" | tee "$d/s1"; grep -q "changed: true" "$d/s1"
"$b" setup --settings "$d/settings.json" --command "$b" | tee "$d/s2"; grep -q "changed: false" "$d/s2"
grep -q '"model": "opus"' "$d/settings.json"
echo "--- PreToolUse denies a direct read"
echo '{"tool_name":"Bash","tool_input":{"command":"op read op://Agents/github/token"}}' | "$b" hook pretooluse | tee "$d/h1"
grep -q '"permissionDecision":"deny"' "$d/h1"
echo "--- PreToolUse lets an ordinary command pass"
echo '{"tool_name":"Bash","tool_input":{"command":"git status"}}' | "$b" hook pretooluse > "$d/h2"
[ ! -s "$d/h2" ]
echo "--- SessionStart with no broker"
BOUNCER_HOME="$d/home" "$b" hook session-start | tee "$d/h3"; grep -q "not running" "$d/h3"
BOUNCER_HOME="$d/home" PATH="$d/bin:$PATH" "$b" serve > "$d/serve.out" &
pid=$!
i=0; while [ ! -S "$d/home/run/broker.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
echo "--- SessionStart with a broker"
BOUNCER_HOME="$d/home" "$b" hook session-start | tee "$d/h4"; grep -q "grants: 0" "$d/h4"
echo "e2e-hooks ok"
