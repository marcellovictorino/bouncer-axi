---
name: bouncer-audit-setup
description: For the owner. Use to schedule the weekly bouncer-axi secret-use audit as an Infinitary automation or a Claude scheduled task, and to check that it works.
---

# bouncer-axi: setting up the weekly audit

The audit reads one command, report --since 7d, and advises on a card. It changes nothing; the owner applies each recommendation with Touch ID.

1. Print the prompt with skill audit-prompt (a copy is committed as audit/weekly-prompt.md). It already uses bouncer-axi as the command name.
2. Run bouncer-axi report --since 7d once yourself, in a session that can reach the broker, and check the output has the period, uses, refused, rules and grants lines. If it says the broker is not running, the owner starts it with bouncer-axi serve first.
3. Schedule the prompt weekly, for example Monday at 9:00 AM, as an Infinitary automation or a Claude scheduled task, whichever the owner uses. Give it only the prompt; it needs no secret, no 1Password access and no file access to the ledger.
4. Show the owner how to pause or remove the schedule in the tool they chose, and that nothing else was installed.
5. Remind the owner that the report command runs without a prompt and never prints a secret value, and that it states reasons as the agent wrote them.
