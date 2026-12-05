// Package store is the one interface between the broker and a password manager
// (VISION.md G4). Rules, grants and the ledger use store-neutral references such
// as secret://agents/github-publish; a mapping file links each to a backend item.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ErrMissing means the reference is unknown or the item is absent.
var ErrMissing = errors.New("secret reference not found")

// Store resolves a reference to a value for one request and says whether it exists.
type Store interface {
	Resolve(ctx context.Context, ref string) (string, error)
	Exists(ctx context.Context, ref string) (bool, error)
}

// OnePassword reads items live with the op command, never copying them.
// Each backend runs as a separate process so it adds no packages to the broker.
type OnePassword struct {
	Mapping map[string]string // secret:// reference -> op:// item
	Op      string            // path of the op program
}

// LoadMapping reads a JSON object of reference to op:// URI.
func LoadMapping(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("secrets mapping: %w", err)
	}
	return m, nil
}

func (o *OnePassword) Resolve(ctx context.Context, ref string) (string, error) {
	uri, ok := o.Mapping[ref]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrMissing, ref)
	}
	out, err := exec.CommandContext(ctx, o.Op, "read", "--no-newline", uri).Output()
	if err != nil {
		return "", fmt.Errorf("%w: %s (op read failed)", ErrMissing, ref)
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func (o *OnePassword) Exists(_ context.Context, ref string) (bool, error) {
	_, ok := o.Mapping[ref]
	return ok, nil
}
