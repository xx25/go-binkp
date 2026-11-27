package binkp

// The send list can grow inside batch 1 (Session.SetRefill): a caller
// whose queue is longer than one page hands the next page over when the
// engine has processed everything so far, before our M_EOB.

import (
	"sync"
	"testing"
	"time"
)

type refillCall struct {
	final   int
	skipped []int
}

// TestRefillSendsEveryPageInOneBatch: three pages go to an ordinary peer
// on one session, in order, and each request reports the whole list so
// far as final.
func TestRefillSendsEveryPageInOneBatch(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	a := mkFile("page1a00.pkt", 1500, 0x11, 1700000000)
	b := mkFile("page2a00.pkt", 900, 0x22, 1700000001)
	c := mkFile("page2b00.pkt", 0, 0x33, 1700000002)
	d := mkFile("page3a00.pkt", 70000, 0x44, 1700000003)
	pages := [][]FileToSend{{b, c}, {d}}

	var mu sync.Mutex
	var calls []refillCall
	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))
	fido.SetRefill(func(final int, skipped []int) []FileToSend {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, refillCall{final, skipped})
		if n := len(calls); n <= len(pages) {
			return pages[n-1]
		}
		return nil
	})
	done := make(chan dpxSkipResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			done <- dpxSkipResult{err: err}
			return
		}
		r, dl, sk, e := fido.ExchangeFiles([]FileToSend{a})
		done <- dpxSkipResult{r, dl, sk, e}
	}()

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	got, _, _, perr := peer.ExchangeFiles(nil)
	require.NoError(t, perr)

	res := <-done
	require.NoError(t, res.err)
	assert.Equal(t, 4, res.delivered)
	assert.Empty(t, res.skipped)
	require.Len(t, got, 4, "one session carried all three pages")
	for i, want := range []FileToSend{a, b, c, d} {
		assert.Equal(t, want.Name, got[i].Name)
		assert.Equal(t, len(want.Data), len(got[i].Data))
	}
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, calls, 3, "asked once per exhausted page; the empty answer ends it")
	assert.Equal(t, []int{1, 3, 4}, []int{calls[0].final, calls[1].final, calls[2].final})
}

// TestRefillReportsSkippedIndices: a file the peer deferred with M_SKIP
// is final (the caller requeues it) and is named in skipped.
func TestRefillReportsSkippedIndices(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	a := mkFile("skipme00.pkt", 800, 0x61, 1700000000)
	b := mkFile("after000.pkt", 800, 0x62, 1700000001)
	var mu sync.Mutex
	var calls []refillCall
	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))
	fido.SetRefill(func(final int, skipped []int) []FileToSend {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, refillCall{final, skipped})
		if len(calls) == 1 {
			return []FileToSend{b}
		}
		return nil
	})
	done := make(chan dpxSkipResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			done <- dpxSkipResult{err: err}
			return
		}
		r, dl, sk, e := fido.ExchangeFiles([]FileToSend{a})
		done <- dpxSkipResult{r, dl, sk, e}
	}()

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})
	n, sz, ts, _ := readUntilFILE(t, clientConn)
	require.Equal(t, a.Name, n)
	require.NoError(t, WriteFrame(clientConn, CmdSKIP(n, sz, ts)))
	recvAndAck(t, clientConn, b)
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-done
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
	assert.Equal(t, []int{0}, res.skipped)
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, calls, 2)
	assert.Equal(t, refillCall{1, []int{0}}, calls[0])
	assert.Equal(t, refillCall{2, []int{0}}, calls[1])
}

// TestRefillHoldsBackTheUncommittedNDFile: under ND the last ACKed file
// is uncommitted on the peer until it sees our next M_FILE or M_EOB, so
// a refill request must not report it final — a caller that booked it
// and then lost the session would have deleted mail the peer discards.
// The NEXT page's first ACK is its proof.
func TestRefillHoldsBackTheUncommittedNDFile(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	a := mkFile("ndpage10.pkt", 1500, 0x71, 1700000000)
	b := mkFile("ndpage20.pkt", 1200, 0x72, 1700000001)
	var mu sync.Mutex
	var calls []refillCall
	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))
	fido.SetRefill(func(final int, skipped []int) []FileToSend {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, refillCall{final, skipped})
		if len(calls) == 1 {
			return []FileToSend{b}
		}
		return nil
	})
	done := make(chan dpxSkipResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			done <- dpxSkipResult{err: err}
			return
		}
		r, dl, sk, e := fido.ExchangeFiles([]FileToSend{a})
		done <- dpxSkipResult{r, dl, sk, e}
	}()

	recvND := func(want FileToSend) {
		n, sz, ts, off := readUntilFILE(t, clientConn)
		require.Equal(t, want.Name, n)
		if off == -1 {
			require.NoError(t, WriteFrame(clientConn, CmdGET(n, sz, ts, 0)))
			n, sz, ts, off = readUntilFILE(t, clientConn)
			require.Equal(t, int64(0), off)
		}
		require.Equal(t, want.Data, readBodyN(t, clientConn, sz))
		require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	}
	runNDPeer(t, clientConn, a, func(string, int64, int64) {
		recvND(b)
		require.NoError(t, WriteFrame(clientConn, CmdEOB()))
		expectFidoEOB(t, clientConn)
		require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	})

	res := <-done
	require.NoError(t, res.err)
	assert.Equal(t, 2, res.delivered)
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, calls, 2)
	assert.Equal(t, 0, calls[0].final, "page 1's only file is ACKed but not committed: not final yet")
	assert.Equal(t, 1, calls[1].final, "page 2's ACK proved page 1; page 2's own file is the one held back now")
}
