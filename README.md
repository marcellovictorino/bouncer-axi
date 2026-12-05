# bouncer-axi

bouncer-axi is a command-line broker that gives agents secrets without ever showing them. 1Password is the store that holds the secrets. Reads and pre-approved writes run on their own; any other write needs Touch ID (or the Mac password when no fingerprint reader is available) for that use, and every use is recorded in a ledger before the secret is released.

Status: early. The broker core works (slice B1): rules, classes, standing grants, a never-list, a denial budget, an append-only ledger, output masking, an API relay and a 1Password backend. Still to come: second-computer access over SSH, agent skills and a Claude Code hook, and the weekly summary. See [VISION.md](VISION.md) for goals and non-goals.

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
