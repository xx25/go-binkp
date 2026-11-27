package binkp

import (
	"strings"
	"testing"
)

// A peer may repeat M_NUL OPT as often as it likes (FTS-1026), and each
// one is honoured — but the tokens kept for display are bounded, and a
// kept token does not pin the frame it came from.
func TestRemoteOptionsKeptAreBounded(t *testing.T) {
	s := &Session{}
	frame := strings.Repeat("a ", 16000) // one full frame of tokens
	for i := 0; i < 400; i++ {
		s.parseNUL("OPT", frame)
	}
	assert.LessOrEqual(t, len(s.remoteInfo.Options), maxKeptOptions)
	kept := 0
	for _, o := range s.remoteInfo.Options {
		kept += len(o)
	}
	assert.LessOrEqual(t, kept, maxKeptOptionBytes)

	// A long token cannot be kept past the byte bound either.
	s = &Session{}
	s.parseNUL("OPT", strings.Repeat("x", 30000))
	assert.Empty(t, s.remoteInfo.Options)
}

// What an option switches on is read from the whole value, however many
// tokens came before it and whether or not it was kept.
func TestRemoteOptionsStillLatchPastTheBound(t *testing.T) {
	s := &Session{}
	s.parseNUL("OPT", strings.Repeat("filler ", 5000)+"NR")
	assert.True(t, s.peerNR, "NR after 5000 tokens in one frame")

	s = &Session{}
	for i := 0; i < 200; i++ {
		s.parseNUL("OPT", "filler filler filler")
	}
	s.parseNUL("OPT", "ND NDA")
	assert.True(t, s.peerND)
	assert.True(t, s.peerNDA)
	assert.True(t, s.peerNR, "ND implies NR")
	assert.Len(t, s.remoteInfo.Options, maxKeptOptions)
}

// The byte bound is cumulative across frames, and a kept token is a copy.
func TestRemoteOptionsByteBoundAcrossFrames(t *testing.T) {
	s := &Session{}
	token := strings.Repeat("k", 2<<10)
	for i := 0; i < 3; i++ {
		s.parseNUL("OPT", token)
	}
	assert.Len(t, s.remoteInfo.Options, 2, "two 2 KiB tokens fit in 4 KiB, the third does not")
}
