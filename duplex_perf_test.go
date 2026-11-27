package binkp

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

// perfLogger discards engine logs so they neither pollute benchmark output nor
// charge logging cost to the measurement.
var perfLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// tcpLoopback returns a connected TCP pair without a *testing.T, so it can drive
// both benchmarks and the goroutine-leak loop. The one-shot accept goroutine
// exits as soon as it accepts; the listener is closed before returning (the
// accepted conn stays valid), so no listener FD or goroutine accumulates across
// the many iterations a leak test / benchmark runs.
func tcpLoopback() (srv, cli net.Conn, err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	type accepted struct {
		c net.Conn
		e error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, e := ln.Accept()
		ch <- accepted{c, e}
	}()
	cli, err = net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	got := <-ch
	if got.e != nil {
		_ = cli.Close()
		return nil, nil, got.e
	}
	return got.c, cli, nil
}

// perfCfg is a binkp/1.1 session config for the full-duplex throughput benchmark.
// PostEOBTimeout is short (200ms) so the post-EOB idle window doesn't dominate the
// measurement — the duplex engine terminates promptly on the empty restart batch
// and so barely touches it.
func perfCfg(addr, name string) SessionConfig {
	return SessionConfig{
		Addresses:        []string{addr},
		SystemName:       name,
		Version:          name + " binkp/1.1",
		HandshakeTimeout: 10 * time.Second,
		TransferTimeout:  5 * time.Second,
		PostEOBTimeout:   200 * time.Millisecond,
		Logger:           perfLogger,
	}
}

// runPerfExchange drives ONE complete session: the server offers serverSend, the
// client offers clientSend, both handshake and ExchangeFiles, and both halves are
// joined before return. Errors abort. Both ends are full-duplex.
//
// Each side CLOSES its connection as soon as its own ExchangeFiles returns —
// mimicking a real dialer/answerer hanging up after its poll. Without this, two
// 1.1 peers that both keep the link open after the transfer each wait out the
// post-EOB idle window (the binkp §3 "is the peer starting another batch?" probe)
// before terminating — ~10s per exchange. The prompt close gives the slower side
// an EOF and isolates the benchmark to the actual transfer + teardown, not the wait.
func runPerfExchange(serverSend, clientSend []FileToSend) error {
	srvConn, cliConn, err := tcpLoopback()
	if err != nil {
		return err
	}

	server := NewSession(srvConn, perfCfg("999:1/469@fidonet", "Server"))
	client := NewSession(cliConn, perfCfg("999:1/1042@fidonet", "Client"))

	var wg sync.WaitGroup
	wg.Add(1)
	var cliErr error
	go func() {
		defer wg.Done()
		defer cliConn.Close() // hang up when done → server gets EOF, no idle wait
		if e := client.HandshakeClient(); e != nil {
			cliErr = fmt.Errorf("client handshake: %w", e)
			return
		}
		if _, _, _, e := client.ExchangeFiles(clientSend); e != nil {
			cliErr = fmt.Errorf("client exchange: %w", e)
		}
	}()

	sErr := func() error {
		defer srvConn.Close() // hang up when done → client gets EOF, no idle wait
		if e := server.Handshake(); e != nil {
			return fmt.Errorf("server handshake: %w", e)
		}
		if _, _, _, e := server.ExchangeFiles(serverSend); e != nil {
			return fmt.Errorf("server exchange: %w", e)
		}
		return nil
	}()
	wg.Wait()
	if sErr != nil {
		return sErr
	}
	return cliErr
}

// TestDuplexNoGoroutineLeak runs many full-duplex exchanges and asserts the
// goroutine count returns to baseline — the reader + writer goroutines each
// session spawns (§2.7) must be joined on EVERY exit path (clean, restart, error).
// A leak here would mean a parked Read/Write was never unblocked + joined.
func TestDuplexNoGoroutineLeak(t *testing.T) {
	if testing.Short() {
		t.Skip("goroutine-leak soak: skipped in -short")
	}
	send := []FileToSend{mkFile("leak0000.pkt", 40000, 0x7E, 1700000000)} // multi-chunk, both ways

	// Warm up so any one-time/lazy goroutines exist before we sample the baseline.
	require.NoError(t, runPerfExchange(send, send))
	settle()
	base := runtime.NumGoroutine()

	const N = 40
	for i := 0; i < N; i++ {
		require.NoError(t, runPerfExchange(send, send), "exchange %d", i)
	}

	// Allow the last exchange's goroutines to wind down before sampling.
	n := base
	for tries := 0; tries < 100; tries++ {
		time.Sleep(10 * time.Millisecond)
		if n = runtime.NumGoroutine(); n <= base+2 {
			break
		}
	}
	assert.LessOrEqualf(t, n, base+2,
		"goroutine leak: baseline %d, %d after %d full-duplex exchanges (reader/writer not joined?)",
		base, n, N)
}

func settle() {
	for i := 0; i < 5; i++ {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
}

// BenchmarkExchangeOneSidedFlush is the one-sided throughput gate (§5, §7): a
// boss→point flush — the server sends a 4 MB bundle, the client only ACKs (the
// common FTN case). Run: go test -bench BenchmarkExchangeOneSidedFlush -benchmem .
func BenchmarkExchangeOneSidedFlush(b *testing.B) {
	const sz = 4 << 20 // 4 MB
	payload := []FileToSend{mkFile("flush000.pkt", sz, 0xBB, 1700000000)}
	b.SetBytes(sz)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := runPerfExchange(payload, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkExchangeEmptyPoll measures the per-session overhead of an empty poll
// (neither side offers a file — handshake + dual-EOB only): the full-duplex engine
// spins up a reader + writer goroutine pair, so this gates that the extra machinery
// does not add meaningful latency to the most common no-traffic poll.
func BenchmarkExchangeEmptyPoll(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := runPerfExchange(nil, nil); err != nil {
			b.Fatal(err)
		}
	}
}
