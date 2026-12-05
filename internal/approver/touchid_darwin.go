//go:build darwin && cgo

package approver

/*
#cgo LDFLAGS: -framework Foundation -framework LocalAuthentication
#include <stdlib.h>
int bouncer_authenticate(const char *reason, int *biometric);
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
	type out struct {
		rc  int
		bio int
	}
	ch := make(chan out, 1)
	reason := C.CString(Describe(p))
	go func() {
		defer C.free(unsafe.Pointer(reason))
		var bio C.int
		rc := C.bouncer_authenticate(reason, &bio)
		ch <- out{int(rc), int(bio)}
	}()
	select {
	case <-ctx.Done():
		return "", false, ctx.Err()
	case o := <-ch:
		switch {
		case o.rc < 0:
			return "", false, errors.New("owner authentication unavailable on this Mac")
		case o.rc == 0:
			return "", false, nil
		case o.bio == 1:
			return "touchid", true, nil
		default:
			return "password", true, nil
		}
	}
}
