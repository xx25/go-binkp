package binkp

// failure-injection coverage for the duplex engine's
// close/error paths that the happy-path tests (duplex_test.go) do
// not exercise — dpxSoftClose's partial-close requeue contract,
// dpxConfirmInFlight's terminal-frame write confirmation, the readClosed ack
// flush, and the headline half-duplex-adversary deadlock witness (the whole
// reason the full-duplex engine exists). The full-duplex engine is the default (dpxCfg leaves it on);
// tests flip it on per-session via dpxCfg / the hand-rolled peers below.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- dpxSoftClose: the partial-close requeue contract ---

// TestDpxSoftCloseQuiescent: a post-exchange close with EVERY outbound file
// delivered is clean — dpxSoftClose returns the soft cause as drainErr (the
// outer loop maps it to a nil session error) and no fatal.
func TestDpxSoftCloseQuiescent(t *testing.T) {
	s := &Session{}

	t.Run("restart batch (batchNum>1) sends nothing → quiescent", func(t *testing.T) {
		d := &dpxState{send: []FileToSend{mkFile("a", 10, 1, 1)}, batchNum: 2}
		drainErr, fatal := s.dpxSoftClose(d, io.EOF)
		require.NoError(t, fatal)
		assert.Equal(t, io.EOF, drainErr, "clean close surfaces the cause as the soft drainErr")
	})

	t.Run("batch 1 with all files ACKed (sendIdx past end) → quiescent", func(t *testing.T) {
		d := &dpxState{send: []FileToSend{mkFile("a", 10, 1, 1)}, batchNum: 1, sendIdx: 1, delivered: 1}
		drainErr, fatal := s.dpxSoftClose(d, io.EOF)
		require.NoError(t, fatal)
		assert.Equal(t, io.EOF, drainErr)
	})
}

// TestDpxSoftClosePartialRequeues: a post-exchange close with outbound files
// STILL UNDELIVERED must return a non-nil (remote-ended) error carrying the
// delivered prefix — NOT a clean nil. This is the requeue contract: the caller
// requeues the undelivered suffix ONLY on a non-nil xferErr; a nil return would
// strand the claimed files (a partial RestartSend that returned
// nil with delivered<len lost mail). The error is remote-ended so we won't echo an
// M_ERR at a peer that already closed.
func TestDpxSoftClosePartialRequeues(t *testing.T) {
	s := &Session{}
	d := &dpxState{
		send: []FileToSend{
			mkFile("a", 10, 1, 1),
			mkFile("b", 10, 2, 2),
			mkFile("c", 10, 3, 3),
		},
		batchNum:  1,
		sendIdx:   1, // a delivered; b, c still owed
		delivered: 1,
	}

	drainErr, fatal := s.dpxSoftClose(d, io.ErrUnexpectedEOF)

	require.Nil(t, drainErr, "an undelivered suffix is NOT a clean drain")
	require.Error(t, fatal, "must be a non-nil terminal error so the suffix requeues, not strands")
	assert.True(t, isRemoteEnded(fatal), "peer-originated, so our M_ERR echo is suppressed")
	assert.Contains(t, fatal.Error(), "1/3", "carries the delivered/total prefix for the operator log")
	// The caller keys requeue on (non-nil err) AND treats
	// send[:delivered] as final — delivered is unchanged by the close.
	assert.Equal(t, 1, d.delivered)
}

// --- dpxConfirmInFlight: confirm a just-ACKed write on a terminal frame ---

// dpxUnitSession builds a Session over one end of a real loopback pair so
// dpxConfirmInFlight's conn.SetDeadline call has a live socket. The peer end is
// closed at cleanup; we never read/write it (the test drives writeDoneCh by hand).
func dpxUnitSession(t *testing.T) *Session {
	t.Helper()
	a, b := loopbackPair(t)
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return NewSession(a, SessionConfig{
		TransferTimeout: 5 * time.Second,
		PostEOBTimeout:  time.Second,
	})
}

// TestDpxConfirmInFlightCounts: a peer ACKs our file (gotMatched) with the last
// data chunk still mid-write (inFlight); a terminal frame then arrives. The
// confirm step must drain the pending writeDone so the chunk's confirmedOff
// completes the file and the delivered prefix advances — otherwise the file is
// under-reported and needlessly resent.
func TestDpxConfirmInFlightCounts(t *testing.T) {
	s := dpxUnitSession(t)
	d := &dpxState{
		send:      []FileToSend{{Name: "x", Data: make([]byte, 100)}},
		sendMtime: []int64{123},
		batchNum:  1,
		sendIdx:   0,
		// File fully handed to the writer; first 50 bytes confirmed, last 50 in flight.
		sentHeader:      true,
		sendOff:         100,
		headerConfirmed: true,
		confirmedOff:    50,
		gotMatched:      true, // matching M_GOT already seen
	}
	inFlight := NewDataFrame(make([]byte, 50)) // the last chunk, writeDone pending

	writeDoneCh := make(chan error, 1)
	writeDoneCh <- nil // the write actually succeeded

	s.dpxConfirmInFlight(d, &inFlight, writeDoneCh)

	assert.Nil(t, inFlight, "inFlight cleared after confirmation")
	assert.Equal(t, 1, d.delivered, "file counted toward delivered, not resent")
	assert.Equal(t, 1, d.sendIdx, "advanced past the confirmed file")
	// The per-file trackers reset once the file advances (dpxTryAdvanceDelivered).
	assert.Equal(t, 0, d.confirmedOff, "per-file send trackers reset after the file advances")
	assert.False(t, d.gotMatched)
}

// TestDpxConfirmInFlightWriteFailed: if the pending write FAILED, the file must
// NOT be confirmed — delivered stays put so the caller resends it rather than
// deleting an outbound file the peer never fully received.
func TestDpxConfirmInFlightWriteFailed(t *testing.T) {
	s := dpxUnitSession(t)
	d := &dpxState{
		send:            []FileToSend{{Name: "x", Data: make([]byte, 100)}},
		sendMtime:       []int64{123},
		batchNum:        1,
		sentHeader:      true,
		sendOff:         100,
		headerConfirmed: true,
		confirmedOff:    50,
		gotMatched:      true,
	}
	inFlight := NewDataFrame(make([]byte, 50))

	writeDoneCh := make(chan error, 1)
	writeDoneCh <- errors.New("broken pipe")

	s.dpxConfirmInFlight(d, &inFlight, writeDoneCh)

	assert.Nil(t, inFlight, "inFlight cleared regardless of the write outcome")
	assert.Equal(t, 50, d.confirmedOff, "a failed write does not advance the confirmed position")
	assert.Equal(t, 0, d.delivered, "the un-confirmed file is NOT reported delivered")
	assert.Equal(t, 0, d.sendIdx)
}

// TestDpxConfirmInFlightNoop: with nothing in flight the confirm is a no-op and
// MUST NOT block on writeDoneCh (there will never be a completion to read).
func TestDpxConfirmInFlightNoop(t *testing.T) {
	s := dpxUnitSession(t)
	d := &dpxState{send: []FileToSend{{Name: "x", Data: make([]byte, 100)}}, sendMtime: []int64{123}, batchNum: 1}
	var inFlight *Frame // nil

	done := make(chan struct{})
	go func() {
		s.dpxConfirmInFlight(d, &inFlight, make(chan error)) // empty channel: would block if read
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dpxConfirmInFlight blocked with no in-flight write")
	}
	assert.Equal(t, 0, d.delivered)
}

// --- readClosed flush: a received file is published even when the peer closes ---

// TestDuplexReadClosedFlushPublishes exercises the readClosed ack-flush path: a
// peer completes a normal exchange in batch 1 (locking everExchanged=true), then
// opens a binkp/1.1 §3 restart batch by pushing a SECOND file and HALF-CLOSING
// its write side (TCP CloseWrite) without an M_EOB. fido receives that second
// file and queues its M_GOT; the read-side EOF then lands while everExchanged is
// already true, so fido takes the readClosed path: flush the queued M_GOT (its
// write side is still live → the ack reaches the peer and the file is published,)
// and return cleanly, rather than abandon the ack unsent.
//
// The two-batch shape is what makes the flush DETERMINISTIC: with a single batch
// the EOF can beat fido's own M_EOB (everExchanged not yet set → a pre-exchange
// "closed before EOB" error). Seeding everExchanged in batch 1 removes that race
// — whichever way the batch-2 M_GOT/EOF interleave, the file is published and the
// return is clean. A FULL close instead of a half-close is intentionally NOT
// tested end-to-end (whether fido's M_GOT write wins the race against the peer's
// teardown is nondeterministic); the write-failure → no-publish half of that contract is
// covered deterministically by TestDpxConfirmInFlightWriteFailed.
func TestDuplexReadClosedFlushPublishes(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))
	file1 := mkFile("batch1aa.pkt", 100, 0x11, 1700000000)
	file2 := mkFile("batch2bb.pkt", 40000, 0x33, 1700000001) // multi-chunk, flushed on close

	fidoDone := make(chan dpxResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			fidoDone <- dpxResult{err: err}
			return
		}
		recv, deliv, _, err := fido.ExchangeFiles(nil) // fido offers nothing
		fidoDone <- dpxResult{recv, deliv, err}
	}()

	peer := NewSession(clientConn, dpxCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	writeWholeFile(t, clientConn, file1)
	require.NoError(t, WriteFrame(clientConn, CmdEOB())) // close batch 1
	// Wait for fido's OWN batch-1 M_EOB before opening batch 2: this is what locks
	// everExchanged=true on fido's side. Without the barrier the peer pipelines
	// file2 into batch 1 and the EOF can beat fido's EOB (a pre-exchange error).
	readUntilEOB(t, clientConn)
	writeWholeFile(t, clientConn, file2) // batch 2 (§3 restart): no M_EOB
	// Half-close: fido's reader sees EOF with file2's M_GOT still queued, but its
	// write side stays live so the flushed M_GOT reaches us.
	require.NoError(t, clientConn.(*net.TCPConn).CloseWrite())

	res := <-fidoDone
	require.NoError(t, res.err, "a restart-batch file then a peer half-close is a clean return")
	require.Len(t, res.received, 2, "both batch files are published (the second via the readClosed flush)")
	assert.Equal(t, file1.Name, res.received[0].Name)
	assert.Equal(t, file2.Name, res.received[1].Name)
	assert.Equal(t, file2.Data, res.received[1].Data)
}

// --- Read-error + failed-in-flight-write: must not deadlock in readClosed ---

// breakConn wraps a net.Conn to deterministically simulate a connection that
// breaks while an outbound write is in flight: arm a failing Write that BLOCKS
// until released (so a test can force the coordinator to process the read-EOF
// while the write is still outstanding), then break Reads to EOF. This drives the
// exact corner the readClosed ACK-flush path must survive: the in-flight write
// fails (so the writer goroutine exits) right as a read error arrives with a
// received file's M_GOT still queued.
type breakConn struct {
	net.Conn
	mu        sync.Mutex
	readEOF   bool
	writeFail bool
	holdWrite chan struct{} // a failing Write blocks here until closed
	writeHeld chan struct{} // closed once a failing Write has been ENTERED (one-shot)
	heldOnce  sync.Once
}

func (c *breakConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	eof := c.readEOF
	c.mu.Unlock()
	if eof {
		return 0, io.EOF
	}
	n, err := c.Conn.Read(b)
	// readEOF may have been set (and a past deadline used to kick us out) while we
	// were blocked — report EOF rather than the deadline error.
	c.mu.Lock()
	eof = c.readEOF
	c.mu.Unlock()
	if eof {
		return 0, io.EOF
	}
	return n, err
}

func (c *breakConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	fail, hold := c.writeFail, c.holdWrite
	c.mu.Unlock()
	if !fail {
		return c.Conn.Write(b)
	}
	c.heldOnce.Do(func() {
		if c.writeHeld != nil {
			close(c.writeHeld)
		}
	})
	if hold != nil {
		<-hold // block until the test releases us
	}
	return 0, errors.New("breakConn: simulated write failure")
}

func (c *breakConn) failNextWrite(hold chan struct{}) {
	c.mu.Lock()
	c.writeFail, c.holdWrite = true, hold
	c.mu.Unlock()
}

func (c *breakConn) breakReads() {
	c.mu.Lock()
	c.readEOF = true
	c.mu.Unlock()
	_ = c.Conn.SetReadDeadline(time.Now().Add(-time.Second)) // unblock a parked Read
}

// TestDuplexReadCloseWithFailedWriteNoDeadlock pins the readClosed write-failure
// guard. fido completes batch 1 (everExchanged), then in the §3 restart batch the
// peer pushes a second file; fido queues its M_GOT and hands it to the writer, the
// write FAILS (so the writer goroutine exits), and a read-EOF lands. Before the
// fix the read-error path would enter readClosed and try to hand the still-queued
// M_GOT to the now-dead writer (`outboundCh <- pendingOut`), blocking the
// coordinator forever (no receiver, no deadline on a channel send). The guard now
// detects the failed in-flight write (dpxConfirmInFlight returns it) and closes
// out via dpxSoftClose instead. The watchdog catches a regression as a hang.
func TestDuplexReadCloseWithFailedWriteNoDeadlock(t *testing.T) {
	rawServer, clientConn := loopbackPair(t)
	defer rawServer.Close()
	defer clientConn.Close()
	bc := &breakConn{Conn: rawServer, writeHeld: make(chan struct{})}

	fido := NewSession(bc, dpxCfg("999:1/469@fidonet", "Fido"))
	file1 := mkFile("brk1aaaa.pkt", 100, 0x11, 1700000000)
	file2 := mkFile("brk2bbbb.pkt", 120, 0x22, 1700000001)

	fidoDone := make(chan dpxResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			fidoDone <- dpxResult{err: err}
			return
		}
		recv, deliv, _, err := fido.ExchangeFiles(nil) // fido offers nothing → pure receive
		fidoDone <- dpxResult{recv, deliv, err}
	}()

	peer := NewSession(clientConn, dpxCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// Batch 1: deliver file1 and complete a dual-EOB so fido latches everExchanged.
	writeWholeFile(t, clientConn, file1)
	require.NoError(t, WriteFrame(clientConn, CmdEOB())) // peer batch-1 M_EOB
	readUntilEOB(t, clientConn)                          // fido's batch-1 M_EOB
	readUntilEOB(t, clientConn)                          // fido's batch-2 restart M_EOB (everExchanged now)

	// Arm: fido's NEXT write (the M_GOT for file2) fails but blocks first, so the
	// read-EOF is guaranteed to be processed while that write is still in flight.
	hold := make(chan struct{})
	bc.failNextWrite(hold)
	writeWholeFile(t, clientConn, file2) // fido receives → queues + writes M_GOT(file2) → held
	select {
	case <-bc.writeHeld:
	case <-time.After(3 * time.Second):
		t.Fatal("fido never attempted the M_GOT write for file2")
	}
	bc.breakReads()                    // read-EOF lands while the M_GOT write is held
	time.Sleep(150 * time.Millisecond) // let the coordinator reach dpxConfirmInFlight
	close(hold)                        // release the failing write → exercises the guard

	select {
	case res := <-fidoDone:
		require.NoError(t, res.err, "a failed in-flight write at read-close is a clean post-exchange return")
		assert.Equal(t, 0, res.delivered, "fido offered nothing")
		require.Len(t, res.received, 1, "file1 published (its M_GOT was sent); file2's M_GOT write failed so it is NOT published")
		assert.Equal(t, file1.Name, res.received[0].Name)
	case <-time.After(4 * time.Second):
		t.Fatal("DEADLOCK: coordinator blocked handing the queued M_GOT to the exited writer")
	}
}

// readUntilEOB reads frames off conn (skipping anything else — M_GOT, data, NUL)
// until an M_EOB arrives, under a generous deadline.
func readUntilEOB(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	for {
		f, err := ReadFrame(conn)
		require.NoError(t, err, "reading toward peer M_EOB")
		if f.Command && f.Type == M_EOB {
			return
		}
	}
}

// writeWholeFile writes an M_FILE header + the file body as ≤16KB data frames.
func writeWholeFile(t *testing.T, conn net.Conn, f FileToSend) {
	t.Helper()
	require.NoError(t, WriteFrame(conn, CmdFILE(f.Name, int64(len(f.Data)), f.Mtime.Unix(), 0)))
	for p := 0; p < len(f.Data); p += 16384 {
		end := p + 16384
		if end > len(f.Data) {
			end = len(f.Data)
		}
		require.NoError(t, WriteFrame(conn, NewDataFrame(f.Data[p:end])))
	}
}

// --- ACK-then-M_ERR: a just-ACKed file still counts under a terminal frame ---

// TestDuplexAckThenError: fido sends one file; the peer ACKs it and IMMEDIATELY
// sends M_ERR (then closes). fido must report the file as delivered (1, not 0 —
// the ACK landed before the terminal frame) and surface a remote-ended error so
// We do not echo a redundant M_ERR back at the peer that already ended.
func TestDuplexAckThenError(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))
	file := mkFile("acker000.pkt", 30000, 0x5C, 1700000000) // multi-chunk

	fidoDone := make(chan dpxResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			fidoDone <- dpxResult{err: err}
			return
		}
		recv, deliv, _, err := fido.ExchangeFiles([]FileToSend{file})
		fidoDone <- dpxResult{recv, deliv, err}
	}()

	peer := NewSession(clientConn, dpxCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// Read fido's whole file, then ACK it and immediately error the session.
	// Do NOT close here: an immediate Close can RST and discard the M_ERR before
	// fido reads it, leaving fido with a generic read error instead of the
	// remote-ended termination we mean to test. The conn is closed at cleanup
	// once fido has read the M_ERR and returned.
	name, size, ts := readWholeFile(t, clientConn)
	require.NoError(t, WriteFrame(clientConn, CmdGOT(name, size, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdERR("going away")))

	res := <-fidoDone
	require.Error(t, res.err, "the peer's M_ERR terminates the session")
	assert.True(t, isRemoteEnded(res.err), "remote-ended, so our M_ERR echo is suppressed")
	assert.Equal(t, 1, res.delivered, "the file ACKed just before M_ERR still counts as delivered")
}

// TestDuplexErrAfterExchangeIsClean pins an engine fix: an
// M_ERR that arrives AFTER a full dual-EOB exchange (the peer's courtesy-restart
// abort) must resolve to a CLEAN return on the duplex engine — the transfer's real
// work is done — not a spurious failure that would requeue an already-delivered
// file. This mirrors the legacy drainPostEOB everExchanged contract. Contrast
// TestDuplexAckThenError, where the M_ERR precedes ANY dual-EOB and so STAYS a
// remote-ended error. dpxCfg advertises binkp/1.1, so fido opens a §3 restart
// batch and reads the M_ERR there with everExchanged already set.
func TestDuplexErrAfterExchangeIsClean(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))
	file := mkFile("acked000.pkt", 20000, 0x4E, 1700000000) // multi-chunk

	fidoDone := make(chan dpxResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			fidoDone <- dpxResult{err: err}
			return
		}
		recv, deliv, _, err := fido.ExchangeFiles([]FileToSend{file})
		fidoDone <- dpxResult{recv, deliv, err}
	}()

	peer := NewSession(clientConn, dpxCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// Complete a full dual-EOB exchange: read + ACK fido's file, read fido's
	// M_EOB, send our M_EOB. THEN abort with M_ERR (the courtesy-restart abort).
	name, size, ts := readWholeFile(t, clientConn)
	require.NoError(t, WriteFrame(clientConn, CmdGOT(name, size, ts)))
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for { // fido emits its M_EOB once its file is ACKed
		f, err := ReadFrame(clientConn)
		require.NoError(t, err)
		if f.Command && f.Type == M_EOB {
			break
		}
	}
	_ = clientConn.SetReadDeadline(time.Time{})
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))             // peer M_EOB — dual-EOB complete
	require.NoError(t, WriteFrame(clientConn, CmdERR("aborting!!"))) // post-exchange abort.
	// Do NOT close here (an immediate Close can RST away the M_ERR before fido
	// reads it); the deferred cleanup closes once fido has returned.

	res := <-fidoDone
	require.NoError(t, res.err, "an M_ERR after a completed dual-EOB exchange must resolve clean")
	assert.Equal(t, 1, res.delivered, "the file delivered before the abort still counts")
	assert.Empty(t, res.received)
}

// readWholeFile reads one M_FILE header + its full body off conn and returns the
// header's (name, size, timestamp) so the caller can ACK it exactly.
func readWholeFile(t *testing.T, conn net.Conn) (name string, size, timestamp int64) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	var remaining int64 = -1
	for {
		f, err := ReadFrame(conn)
		require.NoError(t, err)
		if f.Command {
			if f.Type == M_FILE {
				n, sz, ts, _, perr := ParseFILE(f.Data)
				require.NoError(t, perr)
				name, size, timestamp = n, sz, ts
				remaining = sz
				if remaining == 0 {
					return
				}
			}
			continue
		}
		if remaining > 0 {
			remaining -= int64(len(f.Data))
			if remaining <= 0 {
				return
			}
		}
	}
}

// --- The headline: half-duplex-adversary bilateral-large deadlock witness ---

// halfDuplexAdversary writes its WHOLE file (M_FILE + every data frame + M_EOB)
// before it reads anything — the classic half-duplex shape. Against a half-duplex
// peer that does the same, both block in Write under TCP backpressure and neither
// drains, so the session deadlocks; against a full-duplex peer that keeps reading
// while it writes, the adversary's writes flush and the exchange completes.
//
// It returns once it has received the peer's file, seen its M_GOT for our file,
// and seen its M_EOB — or an error if any wire op fails (e.g. the witness's
// watchdog force-closes the conn during the deadlock).
func halfDuplexAdversary(conn net.Conn, file FileToSend) error {
	mtime := file.Mtime.Unix()
	// Phase 1: write everything, reading nothing.
	if err := WriteFrame(conn, CmdFILE(file.Name, int64(len(file.Data)), mtime, 0)); err != nil {
		return fmt.Errorf("adversary M_FILE: %w", err)
	}
	for p := 0; p < len(file.Data); p += 32000 {
		end := p + 32000
		if end > len(file.Data) {
			end = len(file.Data)
		}
		if err := WriteFrame(conn, NewDataFrame(file.Data[p:end])); err != nil {
			return fmt.Errorf("adversary data: %w", err) // blocks → errors here on deadlock force-close
		}
	}
	if err := WriteFrame(conn, CmdEOB()); err != nil {
		return fmt.Errorf("adversary M_EOB: %w", err)
	}

	// Phase 2: now drain the peer's file + acks.
	var peerName string
	var peerSize, peerTime int64
	var peerRemaining int64 = -1
	var peerFileDone, ourFileAcked, peerEOB bool
	for !(peerFileDone && ourFileAcked && peerEOB) {
		f, err := ReadFrame(conn)
		if err != nil {
			return fmt.Errorf("adversary read: %w", err)
		}
		if !f.Command {
			if peerRemaining > 0 {
				peerRemaining -= int64(len(f.Data))
				if peerRemaining <= 0 {
					peerFileDone = true
					if err := WriteFrame(conn, CmdGOT(peerName, peerSize, peerTime)); err != nil {
						return fmt.Errorf("adversary ACK peer file: %w", err)
					}
				}
			}
			continue
		}
		switch f.Type {
		case M_FILE:
			n, sz, ts, _, perr := ParseFILE(f.Data)
			if perr != nil {
				return fmt.Errorf("adversary parse M_FILE: %w", perr)
			}
			peerName, peerSize, peerTime, peerRemaining = n, sz, ts, sz
			if sz == 0 {
				peerFileDone = true
				if err := WriteFrame(conn, CmdGOT(n, sz, ts)); err != nil {
					return fmt.Errorf("adversary ACK empty peer file: %w", err)
				}
			}
		case M_GOT:
			ourFileAcked = true // only our one file is outstanding
		case M_EOB:
			peerEOB = true
		case M_ERR:
			return fmt.Errorf("adversary got M_ERR: %s", string(f.Data))
		case M_BSY:
			return fmt.Errorf("adversary got M_BSY: %s", string(f.Data))
		}
	}
	return nil
}

// witnessResult captures one bilateral-large run's outcome.
type witnessResult struct {
	fido          dpxResult
	advErr        error
	watchdogFired bool
	elapsed       time.Duration
}

// runBilateralLargeWitness runs a bilateral-large session between fido (server,
// full-duplex) and a half-duplex adversary (client), each with a big file queued
// for the other. An outer watchdog force-closes both conns after `watchdog` as a
// backstop, but the duplex engine drains the adversary while sending so the
// exchange completes well before it fires. Tiny socket buffers make the would-be
// deadlock fire well below any OS-autotuned size, so this is a real regression
// guard against the half-duplex backpressure deadlock the full-duplex engine fixed.
func runBilateralLargeWitness(t *testing.T, watchdog time.Duration) witnessResult {
	t.Helper()
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	// Shrink kernel socket buffers so a 1MB file dwarfs them → reliable
	// backpressure regardless of Linux autotuning. 64KB (not smaller): a too-tiny
	// buffer (≤4KB) triggers TCP silly-window/Nagle stalls that wedge BOTH engines
	// at the transport layer — a false witness. 64KB is comfortably above that
	// floor yet far below a 1MB file, so the deadlock is purely the half-duplex
	// application-level one we mean to demonstrate.
	for _, c := range []net.Conn{serverConn, clientConn} {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(65536)
			_ = tc.SetWriteBuffer(65536)
		}
	}

	const big = 1024 * 1024
	fidoFile := mkFile("fido0000.pkt", big, 0xF1, 1700000000)
	advFile := mkFile("adv00000.pkt", big, 0xAD, 1700000001)

	fidoCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Fido",
		Version:          "Fido binkp/1.1",
		HandshakeTimeout: 30 * time.Second,
		TransferTimeout:  30 * time.Second, // long: the watchdog, not this, breaks a deadlock
	}
	// The adversary advertises binkp/1.0 so fido does NOT open a §3 restart batch
	// (the hand-rolled peer answers exactly one exchange).
	advCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Adv",
		Version:          "Adv binkp/1.0",
		HandshakeTimeout: 30 * time.Second,
		TransferTimeout:  30 * time.Second,
	}

	var fired atomic.Bool
	var wg sync.WaitGroup
	var res witnessResult
	wg.Add(2)

	// Measure elapsed from the same instant the watchdog starts, so the two are
	// directly comparable (the watchdogFired flag is the authoritative deadlock
	// signal regardless; elapsed is just a sanity metric).
	start := time.Now()
	timer := time.AfterFunc(watchdog, func() {
		fired.Store(true)
		_ = serverConn.Close()
		_ = clientConn.Close()
	})

	go func() {
		defer wg.Done()
		adv := NewSession(clientConn, advCfg)
		if err := adv.HandshakeClient(); err != nil {
			res.advErr = fmt.Errorf("adversary handshake: %w", err)
			return
		}
		_ = clientConn.SetDeadline(time.Time{}) // only the watchdog governs the exchange
		res.advErr = halfDuplexAdversary(clientConn, advFile)
	}()

	go func() {
		defer wg.Done()
		fido := NewSession(serverConn, fidoCfg)
		if err := fido.Handshake(); err != nil {
			res.fido = dpxResult{err: err}
			return
		}
		recv, deliv, _, err := fido.ExchangeFiles([]FileToSend{fidoFile})
		res.fido = dpxResult{recv, deliv, err}
	}()

	wg.Wait()
	res.elapsed = time.Since(start)
	timer.Stop()
	res.watchdogFired = fired.Load()
	return res
}

// TestDuplexHalfDuplexAdversaryWitness is the headline full-duplex regression: a
// bilateral-large session against a half-duplex peer that writes a whole 1MB file
// before reading. The duplex engine drains the adversary while sending, so neither
// side wedges and the exchange completes before the outer watchdog fires. The now-
// removed legacy engine (which wrote its file whole before reading) DEADLOCKED
// here — that was the whole reason the full-duplex engine exists; this is the standing guard that the
// duplex engine never regresses to it (the legacy engine was removed,
// so the side-by-side legacy-deadlock subtest went with it).
func TestDuplexHalfDuplexAdversaryWitness(t *testing.T) {
	if testing.Short() {
		t.Skip("bilateral-large deadlock witness: skipped in -short")
	}
	const watchdog = 3 * time.Second

	res := runBilateralLargeWitness(t, watchdog)
	assert.False(t, res.watchdogFired,
		"the duplex engine drains while sending, so the bilateral-large exchange never deadlocks")
	assert.Less(t, res.elapsed, watchdog, "finished well before the watchdog")
	require.NoError(t, res.fido.err)
	assert.Equal(t, 1, res.fido.delivered, "fido's file was ACKed by the adversary")
	require.Len(t, res.fido.received, 1, "fido received the adversary's file")
	assert.Equal(t, mkFile("adv00000.pkt", 1024*1024, 0xAD, 1700000001).Data, res.fido.received[0].Data)
	require.NoError(t, res.advErr, "the adversary completed its half-duplex exchange against duplex fido")
}
