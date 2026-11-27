package binkp

import (
	"testing"
)

type countingGuardFeed struct{ inc, dec int }

func (f *countingGuardFeed) IncNonResumable() { f.inc++ }
func (f *countingGuardFeed) DecNonResumable() { f.dec++ }

// TestGuardCountPairing pins the GuardFeed per-offer pairing through the
// fileResult chokepoint: a non-persistent sink counts once, its
// terminal releases once; persistent sinks never count; a declined
// offer's FileResult (no matching count) never releases; overlapping
// files (the duplex ack-deferred FileResult case) hold independent
// counts.
func TestGuardCountPairing(t *testing.T) {
	feed := &countingGuardFeed{}
	s := &Session{config: SessionConfig{GuardFeed: feed}}

	// Non-persistent sink → counted once, released once at terminal.
	s.guardCountSink("a.pkt", 100, 1, false)
	assert.Equal(t, 1, feed.inc)
	s.fileResult("a.pkt", 100, 1, FileCompleted)
	assert.Equal(t, 1, feed.dec)
	// Repeated terminal for the same file: no double release.
	s.fileResult("a.pkt", 100, 1, FileFailed)
	assert.Equal(t, 1, feed.dec)

	// Persistent (resumable) sink → never counted.
	s.guardCountSink("b.zip", 5000, 2, true)
	assert.Equal(t, 1, feed.inc)
	s.fileResult("b.zip", 5000, 2, FileCompleted)
	assert.Equal(t, 1, feed.dec)

	// Declined offer (never counted) → its FileResult releases nothing.
	s.fileResult("c.zip", 700, 3, FileDeclined)
	assert.Equal(t, 1, feed.dec)

	// Overlapping non-resumable receives (duplex ack-deferred terminal):
	// the first file's terminal must not strip the second's count.
	s.guardCountSink("d1.pkt", 10, 4, false)
	s.guardCountSink("d2.pkt", 20, 5, false)
	assert.Equal(t, 3, feed.inc)
	s.fileResult("d1.pkt", 10, 4, FileCompleted)
	assert.Equal(t, 2, feed.dec)
	s.fileResult("d2.pkt", 20, 5, FileCompleted)
	assert.Equal(t, 3, feed.dec)

	// Duplicate count of an identical in-flight offer is a no-op.
	s.guardCountSink("e.pkt", 30, 6, false)
	s.guardCountSink("e.pkt", 30, 6, false)
	assert.Equal(t, 4, feed.inc)
	s.fileResult("e.pkt", 30, 6, FileAbandoned)
	assert.Equal(t, 4, feed.dec)
}

// TestGuardCountNoFeedIsInert: without a GuardFeed the counting paths
// are inert (the default for every session today).
func TestGuardCountNoFeedIsInert(t *testing.T) {
	s := &Session{}
	assert.NotPanics(t, func() {
		s.guardCountSink("a.pkt", 100, 1, false)
		s.fileResult("a.pkt", 100, 1, FileCompleted)
	})
}
