# bouncer-axi

bouncer-axi is a command-line broker that gives agents secrets without ever showing them. 1Password is the store that holds the secrets. Reads and pre-approved writes run on their own; any other write needs Touch ID (or the Mac password when no fingerprint reader is available) for that use, and every use is recorded in a ledger before the secret is released.

Status: early. The broker core works (slice B1): rules, classes, standing grants, a never-list, a denial budget, an append-only ledger, output masking, an API relay and a 1Password backend. Slice B2 adds second-computer access over SSH. Still to come: agent skills and a Claude Code hook, and the weekly summary. See [VISION.md](VISION.md) for goals and non-goals.

## How it works

The owner runs `bouncer-axi serve` in their login session (so the approval dialog can appear). An agent never sees a value:

```
bouncer-axi run --reason "publish the alpha build" -- /usr/bin/env some-tool arg
bouncer-axi api --reason "create a draft" --method POST --path /v1/drafts --body '{"to":"me"}'
bouncer-axi wait <id>        # when the answer was pending
```

A rule or route names the exact program and arguments (or API method and path), the secrets it needs by store-neutral reference such as `secret://agents/github-publish`, and a class: `read` and `write` return masked output; `disclose` and `irreversible` return exit status only. A request outside every rule is refused and counts against the session's denial budget (3 in a row or 20 in total lock it until the owner unlocks it).

Files live in `$BOUNCER_HOME` (default `~/.config/bouncer-axi`): `rules.json`, `secrets.json` (reference to `op://` item), `grants.json`, `ledger.jsonl`, `run/broker.sock`.

## Known limits

- The session, app and task names come from the launcher's environment and are not verified yet; a program running as the same user can claim any of them. Verified launcher identity and a separate macOS user for agents are not built.
- The never-list is edited in `rules.json` by hand; editing it does not yet ask for Touch ID.
- Masking is best effort (plain, base64, hex, URL-encoded and reversed forms); the disclose and irreversible classes return exit status only for that reason.

## Checks

`scripts/check-no-deps.sh`, `scripts/check-pins.sh`, `scripts/check-repro.sh` and `scripts/e2e.sh` run in CI, alongside `go test`, `go mod verify`, `golangci-lint` and `govulncheck`.

## Use from a second computer

The broker runs on the computer you sit at, because that is where the approval dialog appears. A second computer reaches it through an SSH-forwarded socket, so a request made there raises the same dialog here.

From the broker computer, open an SSH session to the second computer that forwards the broker socket into it, then use the command there with `BOUNCER_SOCKET` pointing at the forwarded path:

```sh
ssh -R /tmp/bouncer.sock:$HOME/.config/bouncer-axi/run/broker.sock <second-computer>
# in that session, on the second computer:
BOUNCER_SOCKET=/tmp/bouncer.sock bouncer-axi run --reason "why" -- <program>
```

The first path after `-R` is created on the second computer; the second is the broker's socket. The dialog and the ledger name the computer the command ran on (the `origin` field). The name is reported by the command itself, so treat it as a label, not proof. The sshd on the second computer must allow stream-local forwarding (the default). `scripts/e2e-ssh.sh` shows the whole path against a throwaway sshd.
