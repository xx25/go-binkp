package binkp

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// takeoverStore is a PartialStore that holds one key at a time and
// implements the takeover: Preempt runs the holder's OnPreempt and then
// frees the key, as partialstore.Store does once the old session's
// teardown closes its writer.
type takeoverStore struct {
	mu       sync.Mutex
	held     bool
	have     int64
	onPre    func()
	preempts int
}

type takeoverWriter struct {
	ramSink
	st *takeoverStore
}

func (w *takeoverWriter) OnPreempt(f func()) {
	w.st.mu.Lock()
	w.st.onPre = f
	w.st.mu.Unlock()
}

func (s *takeoverStore) Open(PartialKey) (PartialWriter, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held {
		return nil, 0, errors.New("busy")
	}
	s.held = true
	return &takeoverWriter{st: s}, s.have, nil
}

func (s *takeoverStore) Preempt(PartialKey, time.Duration) bool {
	s.mu.Lock()
	cb := s.onPre
	held := s.held
	s.mu.Unlock()
	if !held {
		return false
	}
	s.preempts++
	if cb != nil {
		cb()
	}
	s.mu.Lock()
	s.held, s.onPre = false, nil
	s.mu.Unlock()
	return true
}

// TestNewSessionTakesOverAStalledPartial is the 999:1/715 case of
// 2026-10-15: the peer re-dials while our earlier session for the same
// file is still parked on a read. The new session must end the old one
// and resume from the bytes it held, not receive from 0.
func TestNewSessionTakesOverAStalledPartial(t *testing.T) {
	st := &takeoverStore{have: 4096}
	cfg := SessionConfig{PartialStore: st}

	oldConn, oldPeer := net.Pipe()
	defer oldPeer.Close()
	old := &Session{config: cfg, logger: slog.Default(), conn: oldConn, peerKey: "999:9/1@fidonet"}
	sink, _, persistent, err := old.openSink("d0f8f200.th0", 5865, 1)
	require.NoError(t, err)
	require.True(t, persistent)
	defer sink.Close()

	// The old session is parked on a read the peer will never answer.
	readErr := make(chan error, 1)
	go func() {
		_, err := oldConn.Read(make([]byte, 1))
		readErr <- err
	}()

	newConn, newPeer := net.Pipe()
	defer newPeer.Close()
	defer newConn.Close()
	fresh := &Session{config: cfg, logger: slog.Default(), conn: newConn, peerKey: "999:9/1@fidonet"}
	sink2, have, persistent, err := fresh.openSink("d0f8f200.th0", 5865, 1)
	require.NoError(t, err)
	defer sink2.Close()
	require.True(t, persistent, "the new session gets the persistent partial")
	require.Equal(t, int64(4096), have, "and resumes from what it held")
	require.Equal(t, 1, st.preempts)

	select {
	case err := <-readErr:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded, "the old session's read is unblocked")
	case <-time.After(2 * time.Second):
		t.Fatal("the old session was not ended")
	}
}

// busyStore is a PartialStore whose key is always held and which has no
// takeover — a holder in another process, or an older store.
type busyStore struct{}

func (busyStore) Open(PartialKey) (PartialWriter, int64, error) {
	return nil, 0, errors.New("busy")
}

// Without a takeover the old behaviour stands: receive without resume.
func TestNoTakeoverFallsBackToANonResumedReceive(t *testing.T) {
	s := &Session{config: SessionConfig{PartialStore: busyStore{}, ReceiveSpoolDir: t.TempDir()},
		logger: slog.Default(), peerKey: "999:9/1@fidonet"}
	sink, have, persistent, err := s.openSink("x.pkt", 10, 0)
	require.NoError(t, err)
	defer sink.Close()
	require.False(t, persistent)
	require.Zero(t, have)
}
