package binkp

import (
	"os"
	"testing"
	"time"
)

// Paired test sessions are both this package's engines with no product VER,
// so each waits for the other to hang up first; a short grace keeps the
// suite fast. Tests that pin the grace itself read peerCloseGrace.
func TestMain(m *testing.M) {
	peerCloseGrace = 150 * time.Millisecond
	os.Exit(m.Run())
}
