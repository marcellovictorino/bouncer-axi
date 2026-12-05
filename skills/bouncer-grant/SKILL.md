---
name: bouncer-grant
description: For the owner. Use when shaping an Always allow (standing grant) for a bouncer-axi rule: narrow route, daily limit, short life.
---

# bouncer-axi: shaping an Always allow

A grant lets one app run one rule without asking, up to a daily limit, for at most 90 days. Only an approved Touch ID prompt creates one; this skill drafts it and never runs grant itself.

1. Read the past uses of the rule with report --since 30d and read only its output, not the ledger file. Note the app, the uses, the approval methods and the reasons on that rule's line, and the grant lines.
2. Pick the narrowest rule or route that covers the job, and prefer a draft, staging or alpha target to production.
3. Set --per-day near the highest daily use you saw, and --days to 90 or less.
4. Warn the owner if the rule touches the never-list, is irreversible, or uses a broad key. Read and disclose rules cannot be granted.
5. Suggest a dedicated key: a fine-grained GitHub token limited to the repositories and permissions the job uses, or a separate 1Password item.
6. Draft the command for the owner to run: grant --app <app> --rule <rule> --per-day <n> --days <n>. The owner confirms with Touch ID.
7. A grant is not a way round the never-list, and a call outside it, or over its limit, still asks.
