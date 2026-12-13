package main

import (
	"errors"
	"testing"
)

// A second broker on the same home would keep its own grant lock, so a grant's daily
// limit could be used once per broker; only one may hold the home.
func TestSecondBrokerCannotTakeTheHome(t *testing.T) {
	dir := t.TempDir()
	first, err := lockHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockHome(dir); !errors.Is(err, errBrokerRunning) {
		t.Fatalf("second lock: err=%v, want errBrokerRunning", err)
	}
	_ = first.Close()
	again, err := lockHome(dir)
	if err != nil {
		t.Fatalf("lock after the first broker ended: %v", err)
	}
	_ = again.Close()
}
