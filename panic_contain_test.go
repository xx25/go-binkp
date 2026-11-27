package binkp

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// panicOnRead panics inside Read once armed — standing in for a
// transport wrapper or parser fault on the reader goroutine.
type panicOnRead struct {
	net.Conn
	armed atomic.Bool
}

func (p *panicOnRead) Read(b []byte) (int, error) {
	if p.armed.Load() {
		panic("reader fault")
	}
	return p.Conn.Read(b)
}

// A panic on the duplex reader goroutine is that session's error, not
// the end of the process: ExchangeFiles returns it.
func TestDuplexReaderPanicEndsOnlyTheSession(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = 5 * time.Second
	srv, pc := handshakeAsCaller(t, cfg)
	defer pc.Close()
	go func() { // keep our writes from blocking
		buf := make([]byte, 4096)
		for {
			if _, err := pc.Read(buf); err != nil {
				return
			}
		}
	}()

	wrapped := &panicOnRead{Conn: srv.conn}
	wrapped.armed.Store(true)
	srv.conn = wrapped

	done := make(chan error, 1)
	go func() { _, _, _, err := srv.ExchangeFiles(nil); done <- err }()
	select {
	case err := <-done:
		require.Error(t, err)
		require.Contains(t, err.Error(), "reader panic")
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end")
	}
	wrapped.armed.Store(false)
	_ = srv.Close()
}
