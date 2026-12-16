# bouncer-axi

bouncer-axi is a command-line broker that gives agents secrets without ever showing them. 1Password is the store that holds the secrets. Reads and pre-approved writes run on their own; any other write needs Touch ID (or the Mac password when no fingerprint reader is available) for that use, and every use is recorded in a ledger before the secret is released.

Status: early. The broker core works (slice B1): rules, classes, standing grants, a never-list, a denial budget, an append-only ledger, output masking, an API relay and a 1Password backend. Slice B2 adds second-computer access over SSH, slice B3 agent skills and Claude Code hooks, and slice B4 the weekly summary and audit. See [VISION.md](VISION.md) for goals and non-goals.

## How it works

The owner runs `bouncer-axi serve` in their login session (so the approval dialog can appear). One broker serves each `$BOUNCER_HOME`: a second `serve` on the same folder exits with an error while the first runs. An agent never sees a value:

```
bouncer-axi run --reason "publish the alpha build" -- /usr/bin/env some-tool arg
bouncer-axi api --reason "create a draft" --method POST --path /v1/drafts --body '{"to":"me"}'
bouncer-axi wait <id>        # when the answer was pending
```

A rule or route names the exact program and arguments (or API method and path), the secrets it needs by store-neutral reference such as `secret://agents/github-publish`, and a class. A rule also names the absolute folder its program runs in (`dir`); the caller's working folder never changes where it runs, so a relative path or a config file read from that folder means the same thing on every call. Classes: `read` and `write` return masked output; `disclose` and `irreversible` return exit status only. A request outside every rule is refused and counts against the session's denial budget (3 in a row or 20 in total lock it until the owner unlocks it).

Files live in `$BOUNCER_HOME` (default `~/.config/bouncer-axi`): `rules.json`, `secrets.json` (reference to `op://` item), `grants.json`, `ledger.jsonl`, `run/broker.sock`, `run/broker.lock`.

## Known limits

- The session, app and task names come from the launcher's environment and are not verified yet; a program running as the same user can claim any of them. Verified launcher identity and a separate macOS user for agents are not built.
- The never-list is edited in `rules.json` by hand; editing it does not yet ask for Touch ID.
- Masking is best effort (plain, base64, hex, URL-encoded and reversed forms); the disclose and irreversible classes return exit status only for that reason. A secret shorter than 4 bytes cannot be masked, so a read or write rule that uses one is refused before it runs.

## Checks

`scripts/check-no-deps.sh`, `scripts/check-pins.sh`, `scripts/check-repro.sh` and `scripts/e2e.sh` run in CI, alongside `go test`, `go mod verify`, `golangci-lint`, `govulncheck` and gitleaks.

## Use from a second computer

The broker runs on the computer you sit at, because that is where the approval dialog appears. A second computer reaches it through an SSH-forwarded socket, so a request made there raises the same dialog here.

From the broker computer, open an SSH session to the second computer that forwards the broker socket into it, then use the command there with `BOUNCER_SOCKET` pointing at the forwarded path:

```sh
ssh -R <second-home>/.bouncer.sock:$HOME/.config/bouncer-axi/run/broker.sock <second-computer>
# in that session, on the second computer:
BOUNCER_SOCKET=<second-home>/.bouncer.sock bouncer-axi run --reason "why" -- <program>
```

The first path after `-R` is created on the second computer (write out that computer's home folder yourself, since your shell would expand `~` to this one), so choose one in that user's own home folder, not a shared folder such as `/tmp` where another account could take the name first. The second is the broker's socket. OpenSSH leaves the socket file behind when the session ends, so set `StreamLocalBindUnlink yes` in the second computer's `sshd_config`, or the next forward to the same path fails. Stream-local forwarding must also be allowed there (the default).

**Programs run on the broker computer, not on the second one.** A `run` from the second computer executes here, in the folder its rule names. The approval dialog says "Requested from" for the second computer and "Runs here in" for the rule's folder. The `api` command suits remote use best, since it needs no folder. The ledger records the asking computer (`origin`) and its `SSH_CONNECTION` (`ssh_conn`). Both are reported by the command itself, so treat them as labels, not proof. `scripts/e2e-ssh.sh` shows the whole path against a throwaway sshd.

## Skills and hooks for agents

`bouncer-axi skill usage` prints the skill that tells an agent how to ask for a secret; `skill grant` prints the owner's guide to shaping an Always allow. Both are generated from the program, committed under `skills/`, and CI fails when they are stale (`scripts/gen-skills.sh` rewrites them).

`bouncer-axi setup --settings <file>` is the only thing that installs the two Claude Code hooks, and only into the settings file you name; running it twice changes nothing and your other settings stay. The `PreToolUse` hook denies a shell command that reads a secret directly (`op read`, `op item get`, `op inject`, `op run`, `security find-generic-password`) and points the agent to the broker. The `SessionStart` hook tells the session how many grants exist and whether it is locked.

The hooks guard honest agents only: a hijacked agent can run a shell command around them. The broker's rules are the control.

## Weekly summary and audit

`bouncer-axi report --since 7d` prints the period's counts and the change from the one before, the rules used with their class, apps, approval methods, computers, networks and stated reasons, each grant's use and when it was last used, refusals by task, and computers not seen before. It runs without a prompt, changes nothing and prints no secret value; reasons are shown as the agent wrote them. An empty period says `uses: 0`, never blank output. The ledger file itself stays in the broker's folder.

`audit/weekly-prompt.md` is a ready prompt that reads only that output and ends with one card of recommendations for the owner to apply with Touch ID. The `bouncer-audit-setup` skill walks through scheduling it weekly as an Infinitary automation or a Claude scheduled task and checking that it works. Both are generated from the program, and CI fails when they are stale.
