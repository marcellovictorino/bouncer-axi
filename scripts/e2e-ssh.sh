#!/bin/sh
# B2: a command on a second computer reaches the broker over an SSH-forwarded socket.
# The second computer is this one, reached through a throwaway sshd on a loopback port
# with its own host key, so no account setting or real key is touched.
set -e
command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ] || { echo "SKIP: no sshd"; exit 0; }
sshd=$(command -v sshd || echo /usr/sbin/sshd)
d=$(mktemp -d /tmp/bxs.XXXXXX); trap 'kill $pid $sp 2>/dev/null; rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/home"
printf '#!/bin/sh\nprintf "%%s" "s3cr3t-value-123"\n' > "$d/bin/op"; chmod +x "$d/bin/op"
cat > "$d/home/rules.json" <<'J'
{"rules":[{"name":"echo-read","program":"/bin/sh","args":["-c","echo token=$TOKEN"],"env":{"TOKEN":"secret://t"},"dir":"/","class":"read"}]}
J
echo '{"secret://t":"op://Agents/t/credential"}' > "$d/home/secrets.json"
go build -o "$d/bouncer-axi" ./cmd/bouncer-axi
BOUNCER_HOME="$d/home" PATH="$d/bin:$PATH" "$d/bouncer-axi" serve > "$d/serve.out" &
pid=$!
i=0; while [ ! -S "$d/home/run/broker.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
ssh-keygen -q -t ed25519 -N '' -f "$d/hostkey"; ssh-keygen -q -t ed25519 -N '' -f "$d/client"
cp "$d/client.pub" "$d/authorized_keys"; chmod 600 "$d/authorized_keys"
port=$((20000 + $$ % 20000))
cat > "$d/sshd_config" <<C
Port $port
ListenAddress 127.0.0.1
HostKey $d/hostkey
PidFile $d/sshd.pid
AuthorizedKeysFile $d/authorized_keys
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowStreamLocalForwarding yes
StreamLocalBindUnlink yes
C
"$sshd" -D -e -f "$d/sshd_config" 2> "$d/sshd.log" &
sp=$!
i=0; while ! nc -z 127.0.0.1 "$port" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
rsock="$d/fwd.sock"
ssh_() { ssh -i "$d/client" -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile="$d/known" -o StrictHostKeyChecking=accept-new -p "$port" "$@"; }
echo "--- read over the forwarded socket, value masked"
ssh_ -R "$rsock:$d/home/run/broker.sock" 127.0.0.1 "BOUNCER_SOCKET=$rsock BOUNCER_SESSION=ssh BOUNCER_APP=games $d/bouncer-axi run --reason e2e-ssh -- /bin/sh -c 'echo token=\$TOKEN'" | tee "$d/r1"
grep -q "token=\[masked\]" "$d/r1"
if grep -q s3cr3t "$d/r1"; then echo "FAIL: output carries the secret"; exit 1; fi
echo "--- without the forward there is no broker"
if BOUNCER_SOCKET="$d/none.sock" "$d/bouncer-axi" status > "$d/r2"; then echo "FAIL: reached a broker"; exit 1; fi
cat "$d/r2"
grep -q "broker not running" "$d/r2"
echo "--- ledger names the computer the command came from"
grep -q '"origin":"' "$d/home/ledger.jsonl"
if grep -q s3cr3t "$d/home/ledger.jsonl"; then echo "FAIL: ledger carries the secret"; exit 1; fi
echo "e2e-ssh ok"
