# Vision

This vision is an early draft written before any code; it will be revised once the project has history.

bouncer-axi lets agents use secrets without ever holding them. It defends against a careless agent: mistakes and leaks into logs.

## Goals (accept changes that serve these)
- G1 No secret in an agent's hands; output carrying one never reaches it.
- G2 Reads and pre-approved writes run; any other write needs Touch ID for that use.
- G3 Every use is recorded, with its reason and metadata, before release: no record, no release.
- G4 1Password first, behind one store interface; values read at use, never copied.
- G5 One rule set for every agent session, on each of the owner's computers.
- G6 Small enough to own and audit: no outside packages, releases you can verify or build from source.
- G7 Keys are narrow and expire.

## Non-goals (resist changes that add these)
SSH signing, leases, Linux, an MCP server, a menu bar app, network-proxy injection beyond the API-key relay, an extra encryption layer, recording public IP address or location.
