---
name: bouncer-usage
description: Use when a command needs a secret, token or API key. Ask through bouncer-axi instead of reading 1Password or any token yourself.
---

# bouncer-axi: asking for a secret

You never hold secrets. Ask the broker to run the command, or to call the API, and it adds the secret itself. Never read 1Password, a keychain, an environment token or a config file to get one: the owner does not allow it.

## Commands

```
  run --reason <why> [--dir <dir>] -- <program> [args...]   ask to run a program that needs a secret
  api --reason <why> --method <M> --path </p> [--body <json>]   call an API through the broker, which adds the key
  wait <id> [--seconds <n>]                                 wait for an approval to be decided
  status                                                    grants, rules and whether this session is locked
  grant --app <app> --rule <rule> [--per-day <n>] [--days <n>]   owner only: Always allow, needs Touch ID
  revoke --app <app> --rule <rule>                          remove a grant
  unlock                                                    owner only: clear a locked session, needs Touch ID
  report [--since <n>d]                                     weekly summary of uses, grants and refusals, no secret values
  serve                                                     start the broker (the owner's login session)
  skill <usage|grant|audit-setup|audit-prompt>               print an agent skill or the audit prompt, generated from this view
  hook <pretooluse|session-start>                           Claude Code hooks; read the event on stdin
  setup --settings <file> [--command <path>]                owner only: add the two hooks to a Claude Code settings file
```

Every call needs --reason: one sentence on why, for the owner's later audit. The owner never sees it in the approval dialog, so it cannot ask for approval; the dialog shows the task and the exact call.

## What comes back

- read: runs at once. The output has any secret masked.
- write or irreversible: returns status pending with an id. Run wait <id>; the owner approves with Touch ID or a password, or a standing grant lets it run at once.
- disclose: always asks, and returns only the exit status, never output.
- refused: the cause and next step are in the reply. Do not retry the same call; tell the owner in words what you need.
- session locked: three refusals in a row or twenty in total. Stop and tell the owner; only they can run unlock.
- never-list: this call is never allowed, grant or not. Do it only by asking the owner to do it by hand.
- outside any rule: no rule covers this exact command. Ask the owner to add one.

The broker's rules decide, not this guide, so following it only saves refused calls.
