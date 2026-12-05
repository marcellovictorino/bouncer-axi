//go:build !(darwin && cgo)

package approver

import (
	"context"
	"errors"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

// TouchID is unavailable here: without a native dialog nothing can be approved.
type TouchID struct{}

func (TouchID) Approve(context.Context, broker.Prompt) (string, bool, error) {
	return "", false, errors.New("owner authentication needs macOS with cgo")
}
