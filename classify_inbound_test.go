package binkp

import (
	"testing"
)

// TestClassifyInboundHeader pins the pre-body decision table that both the
// legacy receiveFile path and the full-duplex coordinator depend on. It asserts both the decision and the reason tag — the
// reason is what preserves the legacy per-case M_GOT/M_SKIP error/log text.
func TestClassifyInboundHeader(t *testing.T) {
	const (
		size = int64(1234)
		ts   = int64(1700000000)
	)

	t.Run("default accept (no refuse list, no callback)", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		d, reason := s.classifyInboundHeader("normal.pkt", size, ts)
		assert.Equal(t, inboundReceive, d)
		assert.Empty(t, reason)
	})

	t.Run("operator refuse-list match → ack-drop", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.SetRefuseFiles([]string{"*.zip"}, testRefuseMatcher())
		d, reason := s.classifyInboundHeader("big.zip", size, ts)
		assert.Equal(t, inboundAckDrop, d)
		assert.Equal(t, "refuse", reason)
	})

	t.Run("refuse-list miss → receive", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.SetRefuseFiles([]string{"*.zip"}, testRefuseMatcher())
		d, _ := s.classifyInboundHeader("mail.pkt", size, ts)
		assert.Equal(t, inboundReceive, d)
	})

	t.Run("paired-TIC refused payload → ack-drop (case-insensitive)", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.rememberRefusedPayload("payload.rar")
		d, reason := s.classifyInboundHeader("PAYLOAD.RAR", size, ts)
		assert.Equal(t, inboundAckDrop, d)
		assert.Equal(t, "refuse paired payload", reason)
	})

	t.Run("AcceptFile=AcceptSkip → ack-drop", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.SetAcceptFile(func(FileInfo) AcceptDecision { return AcceptSkip })
		d, reason := s.classifyInboundHeader("x.pkt", size, ts)
		assert.Equal(t, inboundAckDrop, d)
		assert.Equal(t, "accept-skip", reason)
	})

	t.Run("AcceptFile=AcceptRefuse → decline", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.SetAcceptFile(func(FileInfo) AcceptDecision { return AcceptRefuse })
		d, reason := s.classifyInboundHeader("x.pkt", size, ts)
		assert.Equal(t, inboundDecline, d)
		assert.Equal(t, "accept-refuse", reason)
	})

	t.Run("AcceptFile=AcceptReceive → receive", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.SetAcceptFile(func(FileInfo) AcceptDecision { return AcceptReceive })
		d, reason := s.classifyInboundHeader("x.pkt", size, ts)
		assert.Equal(t, inboundReceive, d)
		assert.Empty(t, reason)
	})

	t.Run("AcceptFile unknown decision → receive (fail-safe)", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.SetAcceptFile(func(FileInfo) AcceptDecision { return AcceptDecision(99) })
		d, _ := s.classifyInboundHeader("x.pkt", size, ts)
		assert.Equal(t, inboundReceive, d)
	})

	t.Run("operator refuse-list beats AcceptFile (priority)", func(t *testing.T) {
		s := NewSession(nil, SessionConfig{})
		s.SetRefuseFiles([]string{"*.zip"}, testRefuseMatcher())
		s.SetAcceptFile(func(FileInfo) AcceptDecision { return AcceptReceive })
		d, reason := s.classifyInboundHeader("a.zip", size, ts)
		assert.Equal(t, inboundAckDrop, d)
		assert.Equal(t, "refuse", reason)
	})
}
