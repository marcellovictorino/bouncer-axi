//go:build darwin && cgo

package approver

/*
#cgo LDFLAGS: -framework Foundation -framework LocalAuthentication
#include <stdlib.h>
int bouncer_authenticate(const char *reason);
*/
import "C"

import (
	"context"
	"errors"
	"unsafe"

	"github.com/marcellovictorino/bouncer-axi/internal/broker"
)

// TouchID asks through the macOS LocalAuthentication dialog.
type TouchID struct{}

// Approve blocks until the owner answers or ctx ends. The system dialog cannot be
// cancelled from here, so a timeout returns while the dialog may still show; its
// answer is then ignored by the caller.
func (TouchID) Approve(ctx context.Context, p broker.Prompt) (string, bool, error) {
	ch := make(chan int, 1)
	reason := C.CString(Describe(NewDialog(p)))
	go func() {
		defer C.free(unsafe.Pointer(reason))
		ch <- int(C.bouncer_authenticate(reason))
	}()
	select {
	case <-ctx.Done():
		return "", false, ctx.Err()
	case rc := <-ch:
		switch rc {
		case 1:
			return "touchid", true, nil
		case 2:
			return "password", true, nil
		case 0:
			return "", false, nil
		default:
			return "", false, errors.New("owner authentication unavailable on this Mac")
		}
	}
}
