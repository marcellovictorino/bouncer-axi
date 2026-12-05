#!/bin/sh
# End to end through the real binary and a real unix socket, with a stand-in 1Password
# command. Only paths that need no approval run here: asking would open a real dialog.
set -e
root=$(pwd); d=$(mktemp -d); trap 'kill $pid 2>/dev/null; rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/home"
printf '#!/bin/sh\nprintf "%%s" "s3cr3t-value-123"\n' > "$d/bin/op"; chmod +x "$d/bin/op"
cat > "$d/home/rules.json" <<'J'
{"rules":[{"name":"echo-read","program":"/bin/sh","args":["-c","echo token=$TOKEN"],"env":{"TOKEN":"secret://t"},"class":"read"}],
 "never":[{"program":"/bin/sh","args":["-c","rm -rf /prod"],"why":"deletes production"}]}
J
echo '{"secret://t":"op://Agents/t/credential"}' > "$d/home/secrets.json"
go build -o "$d/bouncer-axi" ./cmd/bouncer-axi
export BOUNCER_HOME="$d/home" BOUNCER_SESSION=e2e BOUNCER_APP=games
PATH="$d/bin:$PATH" "$d/bouncer-axi" serve > "$d/serve.out" &
pid=$!
i=0; while [ ! -S "$d/home/run/broker.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
b="$d/bouncer-axi"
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
echo "e2e ok"
