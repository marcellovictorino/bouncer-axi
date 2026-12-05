# bouncer-axi

bouncer-axi is a command-line broker that gives agents secrets without ever showing them. 1Password is the store that holds the secrets. Reads and pre-approved writes run on their own; any other write needs Touch ID for that use, and every use is recorded in a ledger.

Status: early. Only the repository, checks and release pipeline exist so far (`bouncer-axi --version` and a home view); the broker itself is not built yet. See [VISION.md](VISION.md) for goals and non-goals.

## Checks

`scripts/check-no-deps.sh`, `scripts/check-pins.sh` and `scripts/check-repro.sh` run in CI, alongside `go test`, `go mod verify`, `golangci-lint` and `govulncheck`.
