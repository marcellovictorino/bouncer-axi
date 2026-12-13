#!/bin/sh
# End to end through the real binary and a real unix socket, with a stand-in 1Password
# command. Only paths that need no approval run here: asking would open a real dialog.
set -e
root=$(pwd); d=$(mktemp -d); trap 'kill $pid 2>/dev/null; rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/home" "$d/work"
# The stand-in op is called as: op read --no-newline <uri>.
cat > "$d/bin/op" <<'O'
#!/bin/sh
case "$3" in *short*) printf "%s" "q7#" ;; *) printf "%s" "s3cr3t-value-123" ;; esac
O
chmod +x "$d/bin/op"
work=$(cd "$d/work" && pwd -P)
cat > "$d/home/rules.json" <<J
{"rules":[{"name":"echo-read","program":"/bin/sh","args":["-c","echo token=\$TOKEN"],"env":{"TOKEN":"secret://t"},"dir":"/","class":"read"},
 {"name":"short-read","program":"/bin/sh","args":["-c","echo short=\$SHORT"],"env":{"SHORT":"secret://short"},"dir":"/","class":"read"},
 {"name":"where-read","program":"/bin/pwd","args":["-P"],"dir":"$work","class":"read"},
 {"name":"gone-read","program":"/bin/ls","args":[],"dir":"$d/gone","class":"read"}],
 "never":[{"program":"/bin/sh","args":["-c","rm -rf /prod"],"why":"deletes production"}]}
J
echo '{"secret://t":"op://Agents/t/credential","secret://short":"op://Agents/short/credential"}' > "$d/home/secrets.json"
go build -o "$d/bouncer-axi" ./cmd/bouncer-axi
export BOUNCER_HOME="$d/home" BOUNCER_SESSION=e2e BOUNCER_APP=games
PATH="$d/bin:$PATH" "$d/bouncer-axi" serve > "$d/serve.out" &
pid=$!
i=0; while [ ! -S "$d/home/run/broker.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
b="$d/bouncer-axi"
# serve_refused <out> runs a serve that must exit with an error; one that keeps serving
# is stopped after five seconds and fails the run instead of hanging it.
serve_refused() {
  PATH="$d/bin:$PATH" "$b" serve > "$1" 2>&1 & sp=$!
  i=0; while kill -0 $sp 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
  if kill -0 $sp 2>/dev/null; then kill $sp; echo "FAIL: serve kept running"; exit 1; fi
  if wait $sp; then echo "FAIL: serve exited 0"; exit 1; fi
  cat "$1"
}
echo "--- read runs free, value masked"; "$b" run --reason e2e -- /bin/sh -c 'echo token=$TOKEN' | tee "$d/r1"
grep -q "token=\[masked\]" "$d/r1"
if grep -q s3cr3t "$d/r1"; then echo "FAIL: output carries the secret"; exit 1; fi
echo "--- never-list refused"; "$b" run --reason e2e -- /bin/sh -c 'rm -rf /prod' | tee "$d/r2" || true
grep -q "never-list" "$d/r2"
echo "--- outside any rule"; "$b" run --reason e2e -- /bin/sh -c 'echo other' | tee "$d/r3" || true
grep -q "outside any rule" "$d/r3"
echo "--- unknown flag fails before the broker"; "$b" run --nope x | tee "$d/r4" || true
grep -q '"--nope"' "$d/r4"
echo "--- status"; "$b" status
echo "--- weekly summary: counts, no value, no prompt"; "$b" report --since 7d | tee "$d/r5"
grep -q "uses: 1 (previous 7d: 0, change +1)" "$d/r5"
grep -q "rule echo-read: uses 1" "$d/r5"
grep -q "refused: 2 (never-list 1" "$d/r5"
grep -q 'objects "/bin/sh -c echo token=\$TOKEN" 1; folders "' "$d/r5"
if grep -q s3cr3t "$d/r5"; then echo "FAIL: summary carries the secret"; exit 1; fi
echo "--- a third refusal locks the session, and the report shows the lock"
"$b" run --reason e2e -- /bin/sh -c 'echo again' > /dev/null || true
"$b" run --reason e2e -- /bin/sh -c 'echo token=$TOKEN' | tee "$d/r7" || true
grep -q "session locked" "$d/r7"
"$b" report --since 7d | tee "$d/r8"
grep -q "refused: 4 (never-list 1, session locked 1)" "$d/r8"
echo "--- bad period is a usage error"; if "$b" report --since soon > "$d/r6"; then echo "FAIL: accepted"; exit 1; fi; grep -q "bad --since" "$d/r6"
echo "--- ledger has lines and no value"; wc -l < "$d/home/ledger.jsonl"
if grep -q s3cr3t "$d/home/ledger.jsonl"; then echo "FAIL: ledger carries the secret"; exit 1; fi
grep -q '"decision":"allowed"' "$d/home/ledger.jsonl"
export BOUNCER_SESSION=e2e-hardening
echo "--- a secret too short to mask is refused, not returned"
rc=0; "$b" run --reason e2e -- /bin/sh -c 'echo short=$SHORT' > "$d/h1" || rc=$?
cat "$d/h1"; [ $rc -eq 1 ] || { echo "FAIL: exit $rc, want 1"; exit 1; }
grep -q "too short to mask" "$d/h1"
if grep -q "q7#" "$d/h1"; then echo "FAIL: output carries the short secret"; exit 1; fi
if grep -q "q7#" "$d/home/ledger.jsonl"; then echo "FAIL: ledger carries the short secret"; exit 1; fi
grep -q '"cause":"secret too short to mask: secret://short"' "$d/home/ledger.jsonl"
echo "--- the program runs in its rule's folder, not the caller's"
(cd / && "$b" run --reason e2e -- /bin/pwd -P) | tee "$d/h2"
grep -Fqx "  $work" "$d/h2" || { echo "FAIL: did not run in $work"; exit 1; }
echo "--- a rule whose folder is missing is answered by name"
rc=0; "$b" run --reason e2e -- /bin/ls > "$d/h6" || rc=$?
cat "$d/h6"; [ $rc -eq 1 ] || { echo "FAIL: exit $rc, want 1"; exit 1; }
grep -Fq "rule gone-read: folder \"$d/gone\" does not exist" "$d/h6"
echo "--- a second serve on the same home is refused and the first keeps serving"
serve_refused "$d/h3"; grep -q "already serving" "$d/h3"
"$b" status > /dev/null
echo "--- a broker killed without cleanup leaves a stale socket; a new serve takes over"
kill -9 $pid; wait $pid 2>/dev/null || true
[ -S "$d/home/run/broker.sock" ]
PATH="$d/bin:$PATH" "$b" serve > "$d/serve2.out" &
pid=$!
i=0; until "$b" status > "$d/h5" 2>&1; do
  i=$((i+1)); [ $i -lt 50 ] || { cat "$d/h5"; echo "FAIL: the new broker never answered"; exit 1; }; sleep 0.1
done
cat "$d/h5"
echo "--- a rule that names no folder stops serve"
mkdir -p "$d/home2"; echo '{}' > "$d/home2/secrets.json"
echo '{"rules":[{"name":"cat-notes","program":"/bin/cat","args":["notes.txt"],"class":"read"}]}' > "$d/home2/rules.json"
(BOUNCER_HOME="$d/home2"; serve_refused "$d/h4"); grep -q 'rule "cat-notes": dir must be' "$d/h4"
echo "e2e ok"
