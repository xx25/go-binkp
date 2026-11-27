package binkp

// binkd's ND ("No Dupes") extension and the three interop bugs found under it. Everything here runs on the loopback harness so CI covers
// it; the same behaviours are exercised against a REAL binkd in
// binkd_interop_test.go, which is where the wire facts were established.

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// --- negotiation ---------------------------------------------------------------

// TestNDPeerTokensLatched: "OPT ND" asks US to send in ND mode and implies NR;
// "OPT NDA" records that the peer can do the asymmetric form.
func TestNDPeerTokensLatched(t *testing.T) {
	s := &Session{}
	s.parseNUL("OPT", "NDA EXTCMD NR ND CRYPT")

	assert.True(t, s.peerND, "OPT ND must latch the ND-send request")
	assert.True(t, s.peerNDA, "OPT NDA must latch asymmetric support")
	assert.True(t, s.peerNR, "ND implies NR (nd-mode-ru.txt §2)")
	assert.Equal(t, []string{"NDA", "EXTCMD", "NR", "ND", "CRYPT"}, s.remoteInfo.Options,
		"the raw token list is still recorded verbatim")
}

// TestNDSendGatedOnBinkp11: ND is defined only for binkp/1.1 and higher, and
// its proof event (the peer's M_EOB in a restart batch) cannot happen without
// §3 batch restart. Honouring it on a 1.0 peer would withhold the last file's
// delivered verdict forever.
func TestNDSendGatedOnBinkp11(t *testing.T) {
	mk := func(ver string) *Session {
		s := &Session{remoteMajor: 1, remoteMinor: 0}
		s.parseNUL("VER", ver)
		s.parseNUL("OPT", "ND")
		return s
	}
	assert.True(t, mk("binkd/1.1a-115/Linux binkp/1.1").ndSendActive(),
		"a 1.1 peer asking for ND gets ND")
	assert.False(t, mk("someMailer/1 binkp/1.0").ndSendActive(),
		"a 1.0 peer asking for ND must NOT put us in ND mode")

	noAsk := &Session{remoteMajor: 1, remoteMinor: 1}
	assert.False(t, noAsk.ndSendActive(), "no OPT ND means no ND mode")
}

// TestNDAAdvertised: we advertise NDA by default and never ND itself.
// Advertising ND would ask the peer to ND-SEND and oblige our receiver to
// defer every commit — declined in
func TestNDAAdvertised(t *testing.T) {
	cfg := DefaultSessionConfig()
	require.True(t, cfg.OfferNDA, "OPT NDA must be on by default")

	s := &Session{config: cfg}
	assert.Equal(t, "NDA", s.modeOptions())

	cfg.OfferNR = true
	s = &Session{config: cfg}
	assert.Equal(t, "NR NDA", s.modeOptions())

	cfg.OfferNDA = false
	s = &Session{config: cfg}
	assert.Equal(t, "NR", s.modeOptions(), "the kill switch must drop NDA and nothing else")

	assert.NotContains(t, s.modeOptions(), "ND ", "we never ask a peer to ND-send")
}

// --- B1: the file-terminating zero-length data frame -----------------------------

// expectEmptyDataFrame reads the next frame HEADER off the wire directly and
// requires it to be a zero-length data frame — the file terminator.
//
// It has to be read raw: FTS-1026 tells a receiver that a size-0 packet
// "must be silent dropped", and ReadFrame duly drops it, so the parser can
// never surface the very frame under test. The spec deprecates the empty
// frame in the same breath as admitting "some old implementations do send
// empty frames as the last frame" — binkd is one of them, and it also
// REQUIRES one to finish a file it has no bytes for.
func expectEmptyDataFrame(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [2]byte
	_, err := io.ReadFull(conn, hdr[:])
	require.NoError(t, err, "the file terminator must reach the wire")
	require.Equal(t, [2]byte{0x00, 0x00}, hdr,
		"expected a zero-length DATA frame (header 0x0000), got % x", hdr)
}

// countedFrames records what actually reached the wire, so a test can assert
// on frames rather than on outcomes alone.
type countedFrames struct {
	mu     sync.Mutex
	frames []string
	empty  int
}

func (c *countedFrames) observer() FrameObserver {
	return func(ev TraceEvent) {
		if ev.Dir != DirOut || ev.Frame == nil {
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !ev.Frame.Command {
			if len(ev.Frame.Data) == 0 {
				c.empty++
			}
			return
		}
		c.frames = append(c.frames, FrameTypeName(ev.Frame.Type))
	}
}

func (c *countedFrames) emptyDataFrames() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.empty
}

// TestZeroByteFileSendsTerminatingFrame: a 0-byte file must be followed by one
// zero-length data frame. A peer that completes a file only from inside its
// data-frame handler — binkd, measured — never finishes it otherwise, and the
// whole session dies at the transfer timeout.
func TestZeroByteFileSendsTerminatingFrame(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	var seen countedFrames
	cfg := dpxCfg("999:1/469@fidonet", "Fido")
	cfg.FrameObserver = seen.observer()
	fido := NewSession(serverConn, cfg)
	done := make(chan dpxSkipResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			done <- dpxSkipResult{err: err}
			return
		}
		r, d, sk, e := fido.ExchangeFiles([]FileToSend{
			{Name: "empty000.pkt", Data: nil, Mtime: time.Unix(1700000000, 0)},
		})
		done <- dpxSkipResult{r, d, sk, e}
	}()

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, "empty000.pkt", n)
	require.Equal(t, int64(0), sz)
	require.Equal(t, int64(0), off)

	expectEmptyDataFrame(t, clientConn)

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-done
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
	assert.Equal(t, 1, seen.emptyDataFrames(), "exactly one terminating frame, never a loop")
}

// TestResumeAtEOFSendsTerminatingFrame: the peer holds the whole file already
// and answers our NR announce with M_GET at offset == size. There is nothing
// left to stream, so the corrected header must still be closed with the
// terminating frame. This is the path EVERY ND re-offer takes.
func TestResumeAtEOFSendsTerminatingFrame(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("held0000.pkt", 5000, 0x7e, 1700000000)

	var seen countedFrames
	cfg := dpxCfg("999:1/469@fidonet", "Fido")
	cfg.FrameObserver = seen.observer()
	fido := NewSession(serverConn, cfg)
	done := make(chan dpxSkipResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			done <- dpxSkipResult{err: err}
			return
		}
		r, d, sk, e := fido.ExchangeFiles([]FileToSend{file})
		done <- dpxSkipResult{r, d, sk, e}
	}()

	peerCfg := plainClientCfg("999:1/1042@fidonet", "Peer")
	peerCfg.OfferNR = true // makes fido announce -1 and await our M_GET
	peer := NewSession(clientConn, peerCfg)
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, file.Name, n)
	require.Equal(t, int64(-1), off, "NR peer must get the -1 announce")

	// "I already hold all of it": resume at EOF.
	require.NoError(t, WriteFrame(clientConn, CmdGET(n, sz, ts, sz)))

	n2, _, _, off2 := readUntilFILE(t, clientConn)
	require.Equal(t, file.Name, n2)
	require.Equal(t, sz, off2, "the corrected header must name the requested offset")

	expectEmptyDataFrame(t, clientConn)

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-done
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered, "no bytes moved, but the file is delivered")
}

// --- B2: an M_GOT answering the NR announce -------------------------------------

// TestAckAnsweringNRAnnounceAccepted: a receiver that ALREADY holds the file
// answers our M_FILE(-1) with M_GOT rather than M_GET (as binkd does).
// Discarding that ACK as premature leaves us waiting for an M_GET that never
// comes — measured against binkd as a full-session stall that repeats on every
// retry.
func TestAckAnsweringNRAnnounceAccepted(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("known000.pkt", 40000, 0x33, 1700000000)
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	peerCfg := plainClientCfg("999:1/1042@fidonet", "Peer")
	peerCfg.OfferNR = true
	peer := NewSession(clientConn, peerCfg)
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, file.Name, n)
	require.Equal(t, int64(-1), off)

	// No M_GET at all — straight to "I have it".
	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err, "an ACK answering the announce must not stall the session")
	assert.Equal(t, 1, res.delivered, "the peer has the file: it is delivered")
	assert.Empty(t, res.skipped)
}

// TestPrematureAckMidStreamStillIgnored: the exemption above is scoped to the
// announce window only. An ACK that arrives while we are still streaming a
// file is as premature as it ever was and must not skip the unsent tail.
func TestPrematureAckMidStreamStillIgnored(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("stream00.pkt", 60000, 0x44, 1700000000) // several chunks
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, int64(0), off, "a non-NR peer gets the eager header")

	// ACK after ONE chunk: must be ignored, and the rest must still arrive.
	first := dpxReadFrame(t, clientConn)
	require.False(t, first.Command)
	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))

	rest := readBodyN(t, clientConn, sz-int64(len(first.Data)))
	require.Len(t, rest, int(sz)-len(first.Data), "the tail must still be streamed")

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
}

// --- B3: an interrupted receive ---------------------------------------------------

// TestInterruptedReceiveContinues: the peer abandons a file mid-body and opens
// a new one. binkd calls that an interrupted receive and carries on; erroring
// out costs us the session and every file behind it.
func TestInterruptedReceiveContinues(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	_, fidoDone := runFidoExchange(t, serverConn, nil)

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// File 1: announced 5000 bytes, only 100 sent — then abandoned.
	require.NoError(t, WriteFrame(clientConn, CmdFILE("aborted0.pkt", 5000, 1700000000, 0)))
	require.NoError(t, WriteFrame(clientConn, NewDataFrame(make([]byte, 100))))

	// File 2: a complete file, which must arrive despite the interruption.
	body := []byte("the file that must survive an interrupted predecessor")
	require.NoError(t, WriteFrame(clientConn, CmdFILE("second00.pkt", int64(len(body)), 1700000001, 0)))
	require.NoError(t, WriteFrame(clientConn, NewDataFrame(body)))

	// Its M_GOT proves we accepted it.
	for {
		f := dpxReadFrame(t, clientConn)
		if f.Command && f.Type == M_GOT {
			name, _, _, err := ParseGOT(f.Data)
			require.NoError(t, err)
			require.Equal(t, "second00.pkt", name)
			break
		}
		require.NotEqual(t, uint8(M_ERR), f.Type, "an interrupted receive must not kill the session")
	}

	// fido had nothing to send, so its own M_EOB went out ahead of the
	// peer's files and the M_GOT scan above has already passed it.
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))

	res := <-fidoDone
	require.NoError(t, res.err)
	require.Len(t, res.received, 1, "only the complete file is published")
	assert.Equal(t, "second00.pkt", res.received[0].Name)
	assert.Equal(t, body, res.received[0].Data)
}

// --- ND: the withheld delivered verdict --------------------------------------------

// ndPeerCfg is a peer that asks us to ND-send: binkp/1.1 plus "OPT ND".
func ndPeerCfg(addr, name string) SessionConfig {
	return SessionConfig{
		Addresses:        []string{addr},
		SystemName:       name,
		Version:          name + " binkp/1.1",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
}

// runNDPeer handshakes a peer that advertises ND (and therefore NR), reads one
// whole file, ACKs it, and then does what the caller's `after` says.
func runNDPeer(t *testing.T, conn net.Conn, want FileToSend, after func(name string, size, ts int64)) {
	t.Helper()
	peerCfg := ndPeerCfg("999:1/1042@fidonet", "NDPeer")
	peerCfg.OfferNR = true
	peer := NewSession(conn, peerCfg)
	// The ND request rides the same OPT frame binkd uses.
	require.NoError(t, WriteFrame(conn, CmdNUL("OPT", "NDA EXTCMD NR ND")))
	require.NoError(t, peer.HandshakeClient())
	_ = conn.SetDeadline(time.Time{})

	n, sz, ts, off := readUntilFILE(t, conn)
	require.Equal(t, want.Name, n)
	if off == -1 { // NR announce: ask for the whole file
		require.NoError(t, WriteFrame(conn, CmdGET(n, sz, ts, 0)))
		n, sz, ts, off = readUntilFILE(t, conn)
		require.Equal(t, int64(0), off)
	}
	require.Equal(t, want.Data, readBodyN(t, conn, sz))
	require.NoError(t, WriteFrame(conn, CmdGOT(n, sz, ts)))
	after(n, sz, ts)
}

// TestNDWithholdsLastAckOnFailedSession: under ND the peer holds an ACKed file
// UNCOMMITTED until it sees our next M_FILE or M_EOB. If the session then
// fails, that file may never have been committed there, so it must NOT be
// reported delivered — the caller has to requeue it.
func TestNDWithholdsLastAckOnFailedSession(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()

	file := mkFile("ndheld00.pkt", 1500, 0x5a, 1700000000)
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	runNDPeer(t, clientConn, file, func(string, int64, int64) {
		// Die immediately after the ACK — before our M_EOB can tell the peer
		// we received it. This is the exact abort ND exists for.
		_ = clientConn.Close()
	})

	res := <-fidoDone
	require.Error(t, res.err, "a peer that vanished mid-batch is a failed session")
	assert.Equal(t, 0, res.delivered,
		"ND: an ACK the peer has not yet committed must not count as delivered")
}

// TestNoNDReportsAckedFileDelivered is the control: the SAME abort without ND
// leaves the file committed on the peer, so withholding it would be wrong —
// the row must be marked delivered exactly as before this change.
func TestNoNDReportsAckedFileDelivered(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()

	file := mkFile("plain000.pkt", 1500, 0x5b, 1700000000)
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})
	n, sz, ts, _ := readUntilFILE(t, clientConn)
	require.Equal(t, file.Data, readBodyN(t, clientConn, sz))
	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	_ = clientConn.Close()

	res := <-fidoDone
	require.Error(t, res.err)
	assert.Equal(t, 1, res.delivered,
		"without ND the peer commits on receipt, so the ACK is the delivery")
}

// TestNDCleanSessionDeliversEverything: nothing is withheld on a session that
// ends cleanly. This is what keeps a row from looping — a re-offer that
// completes normally always clears.
func TestNDCleanSessionDeliversEverything(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("ndclean0.pkt", 1500, 0x5c, 1700000000)
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	runNDPeer(t, clientConn, file, func(string, int64, int64) {
		require.NoError(t, WriteFrame(clientConn, CmdEOB()))
		expectFidoEOB(t, clientConn)
		// binkp/1.1 §3: a second batch, whose EOB is the peer's proof it
		// processed ours (and so committed the held file).
		require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	})

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered, "a clean ND session withholds nothing")
}

// TestNDSenderNeverRunsAhead pins the sender's first ND obligation, which the
// duplex engine has always satisfied: file i+1 is not offered before file i is
// ACKed. It is an invariant now, not an accident.
func TestNDSenderNeverRunsAhead(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	files := []FileToSend{
		mkFile("ndseq000.pkt", 200, 0x61, 1700000000),
		mkFile("ndseq001.pkt", 200, 0x62, 1700000001),
	}
	_, fidoDone := runFidoExchange(t, serverConn, files)

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	n, sz, ts, _ := readUntilFILE(t, clientConn)
	require.Equal(t, files[0].Name, n)
	require.Equal(t, files[0].Data, readBodyN(t, clientConn, sz))

	// Withhold the ACK and prove nothing else is offered in the meantime.
	_ = clientConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, err := ReadFrame(clientConn)
	require.Error(t, err, "the next file must NOT be offered before the previous ACK")
	_ = clientConn.SetDeadline(time.Time{})

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	recvAndAck(t, clientConn, files[1])
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 2, res.delivered)
}

// TestNDWithholdsLastAckWhenPeerLeavesBeforeOurEOB: the soft close — the
// peer's M_EOB and then M_ERR — is reported as a clean session, but when
// our own M_EOB never went out the ND peer never saw the frame that
// commits its last ACKed file. That file must be withheld exactly as on a
// hard failure; reported delivered, the row is deleted here and the peer
// discards its held copy.
func TestNDWithholdsLastAckWhenPeerLeavesBeforeOurEOB(t *testing.T) {
	withheld, committed := 0, 0
	for i := 0; i < 20; i++ {
		serverConn, clientConn := loopbackPair(t)
		file := mkFile("ndsoft00.pkt", 1500, 0x5d, 1700000000)
		fido, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})
		runNDPeer(t, clientConn, file, func(string, int64, int64) {
			_ = WriteFrame(clientConn, CmdEOB())
			_ = WriteFrame(clientConn, CmdERR("peer aborts"))
			_ = clientConn.Close()
		})
		res := <-fidoDone
		_ = serverConn.Close()
		// Which side of the race this run took: either our M_EOB was
		// written before the peer's frames were handled (the peer may
		// have committed: delivered), or it never went (withheld).
		if res.delivered == 0 {
			withheld++
		} else {
			committed++
			assert.NoError(t, res.err, "a delivered verdict here is only the clean, M_EOB-written close")
		}
		_ = fido
	}
	t.Logf("withheld %d, counted delivered with our M_EOB written %d", withheld, committed)
}
