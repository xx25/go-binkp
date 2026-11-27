package binkp

// FTS-1026 conformance for two answering-peer verbs on OUR outbound files:
//
//   - M_SKIP (non-destructive skip): the peer declines the current file for
//     THIS session. The batch must continue with the next file — not end the
//     session — and the skipped index is reported so the caller requeues it.
//   - plain-mode M_GET: a peer holding a partial from a broken session may
//     answer our eager M_FILE(0) with M_GET(off) at any point (mid-stream or
//     after we finished streaming). The spec's M_GET "MUST force" sending
//     from the requested offset: we re-emit a corrected M_FILE(off) and
//     stream the tail.
//
// Same hand-rolled-peer harness as duplex_resume_test.go: fido runs the real
// duplex engine, the peer speaks raw frames.

import (
	"net"
	"testing"
	"time"
)

// dpxSkipResult mirrors dpxResult plus the skipped indices.
type dpxSkipResult struct {
	received  []ReceivedFile
	delivered int
	skipped   []int
	err       error
}

// runFidoExchange handshakes fido (server side) and runs ExchangeFiles in a
// goroutine, returning the result channel.
func runFidoExchange(t *testing.T, conn net.Conn, send []FileToSend) (*Session, chan dpxSkipResult) {
	t.Helper()
	fido := NewSession(conn, dpxCfg("999:1/469@fidonet", "Fido"))
	done := make(chan dpxSkipResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			done <- dpxSkipResult{err: err}
			return
		}
		r, d, sk, e := fido.ExchangeFiles(send)
		done <- dpxSkipResult{r, d, sk, e}
	}()
	return fido, done
}

// readUntilFILE reads frames, discarding data frames (the stale tail of a
// skipped/repositioned file) until an M_FILE header arrives, and returns its
// parsed fields.
func readUntilFILE(t *testing.T, conn net.Conn) (name string, size, ts, off int64) {
	t.Helper()
	for {
		f := dpxReadFrame(t, conn)
		if !f.Command {
			continue // stale data of a skipped/repositioned file — the peer discards it
		}
		require.Equal(t, M_FILE, int(f.Type), "expected an M_FILE header, got %s", FrameTypeName(f.Type))
		n, sz, tstamp, o, err := ParseFILE(f.Data)
		require.NoError(t, err)
		return n, sz, tstamp, o
	}
}

// recvAndAck reads one full file (header + body) and ACKs it.
func recvAndAck(t *testing.T, conn net.Conn, want FileToSend) {
	t.Helper()
	n, sz, ts, off := readUntilFILE(t, conn)
	require.Equal(t, want.Name, n)
	require.Equal(t, int64(0), off)
	body := readBodyN(t, conn, sz)
	require.Equal(t, want.Data, body)
	require.NoError(t, WriteFrame(conn, CmdGOT(n, sz, ts)))
}

// TestDuplexSkipContinuesBatch: the peer receives file 1 in full but answers
// M_SKIP instead of M_GOT. The batch must continue — files 2 and 3 delivered,
// file 1 reported skipped — and the session must end cleanly.
func TestDuplexSkipContinuesBatch(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	files := []FileToSend{
		mkFile("skip0000.pkt", 20000, 0x11, 1700000000),
		mkFile("keep0001.pkt", 300, 0x22, 1700000001),
		mkFile("keep0002.pkt", 25000, 0x33, 1700000002),
	}
	_, fidoDone := runFidoExchange(t, serverConn, files)

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// File 1: read in full, then decline it with M_SKIP.
	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, files[0].Name, n)
	require.Equal(t, int64(0), off)
	_ = readBodyN(t, clientConn, sz)
	require.NoError(t, WriteFrame(clientConn, CmdSKIP(n, sz, ts)))

	// Files 2 + 3 must still arrive and ACK normally.
	recvAndAck(t, clientConn, files[1])
	recvAndAck(t, clientConn, files[2])

	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err, "a skip must not fail the session")
	assert.Equal(t, 2, res.delivered, "the two ACKed files count delivered")
	assert.Equal(t, []int{0}, res.skipped, "the declined file is reported by index")
	assert.Empty(t, res.received)
}

// TestDuplexSkipMidStream: the peer skips file 1 after only its first data
// chunk — fido must stop streaming it, advance to file 2, and the stale
// in-flight chunks of file 1 must not corrupt file 2's delivery tracking.
func TestDuplexSkipMidStream(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	files := []FileToSend{
		mkFile("skipmid0.pkt", 60000, 0x44, 1700000000), // 4 chunks
		mkFile("keepmid1.pkt", 40000, 0x55, 1700000001), // 3 chunks
	}
	_, fidoDone := runFidoExchange(t, serverConn, files)

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// File 1: read the header + ONE data frame, then skip immediately.
	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, files[0].Name, n)
	require.Equal(t, int64(0), off)
	f := dpxReadFrame(t, clientConn)
	require.False(t, f.Command, "first body chunk")
	require.NoError(t, WriteFrame(clientConn, CmdSKIP(n, sz, ts)))

	// File 2 arrives next (readUntilFILE discards file 1's stale tail chunks).
	recvAndAck(t, clientConn, files[1])

	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
	assert.Equal(t, []int{0}, res.skipped)
}

// TestDuplexSkipOnlyFile: skipping the only queued file ends the batch
// cleanly with nothing delivered — the old behaviour failed the session.
func TestDuplexSkipOnlyFile(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("skiponly.pkt", 5000, 0x66, 1700000000)
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	n, sz, ts, _ := readUntilFILE(t, clientConn)
	_ = readBodyN(t, clientConn, sz)
	require.NoError(t, WriteFrame(clientConn, CmdSKIP(n, sz, ts)))

	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err, "an all-skipped batch is still a clean session")
	assert.Equal(t, 0, res.delivered)
	assert.Equal(t, []int{0}, res.skipped)
}

// TestDuplexNRSkipAdvances: in NR mode the peer answers the M_FILE(-1)
// announce with M_SKIP (it wants the file some other time). fido must advance
// to the next file's announce instead of hanging in the awaitingGet state.
func TestDuplexNRSkipAdvances(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	files := []FileToSend{
		mkFile("nrskip00.pkt", 9000, 0x77, 1700000000),
		mkFile("nrkeep01.pkt", 7000, 0x88, 1700000001),
	}
	_, fidoDone := runFidoExchange(t, serverConn, files)

	peer := NewSession(clientConn, nrClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// File 1: the -1 announce, declined with M_SKIP (no M_GET ever sent).
	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, files[0].Name, n)
	require.Equal(t, int64(-1), off, "NR announce")
	require.NoError(t, WriteFrame(clientConn, CmdSKIP(n, sz, ts)))

	// File 2's announce follows; resume it from 0 and receive it.
	n2, sz2, ts2, off2 := readUntilFILE(t, clientConn)
	require.Equal(t, files[1].Name, n2)
	require.Equal(t, int64(-1), off2, "next file re-enters NR announce")
	require.NoError(t, WriteFrame(clientConn, CmdGET(n2, sz2, ts2, 0)))
	_, _, _, off3 := readUntilFILE(t, clientConn)
	require.Equal(t, int64(0), off3, "corrected header")
	body := readBodyN(t, clientConn, sz2)
	require.Equal(t, files[1].Data, body)
	require.NoError(t, WriteFrame(clientConn, CmdGOT(n2, sz2, ts2)))

	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
	assert.Equal(t, []int{0}, res.skipped)
}

// TestDuplexPlainGetMidStream: a plain-mode (non-NR) peer answers our eager
// M_FILE(0) with M_GET(off) while the body is still streaming. fido must
// re-emit a corrected M_FILE(off) and stream the tail from there.
func TestDuplexPlainGetMidStream(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("plainget.pkt", 60000, 0x99, 1700000000) // 4 chunks
	const resumeAt = 48000
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// Eager header at offset 0; ask for a resume as soon as it arrives.
	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, file.Name, n)
	require.Equal(t, int64(0), off, "plain-mode eager send announces offset 0")
	require.NoError(t, WriteFrame(clientConn, CmdGET(n, sz, ts, resumeAt)))

	// The corrected header names the requested offset (any data frames read
	// before it are the already-in-flight prefix the peer discards).
	_, _, _, off2 := readUntilFILE(t, clientConn)
	require.Equal(t, int64(resumeAt), off2, "corrected header carries the M_GET offset")
	tail := readBodyN(t, clientConn, sz-resumeAt)
	require.Equal(t, file.Data[resumeAt:], tail, "tail streamed from the requested offset")

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered, "the repositioned file is delivered")
	assert.Empty(t, res.skipped)
}

// TestDuplexRepeatedGetBounded: a peer that spams M_GET(0) to restream the
// same file forever is bounded — past maxGetRepositions the M_GETs are
// ignored, and the file still completes when the peer finally ACKs. Without
// the cap this loops indefinitely (each honoured M_GET rearms the deadline).
func TestDuplexRepeatedGetBounded(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("spamget0.pkt", 8000, 0xBB, 1700000000)
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, file.Name, n)
	require.Equal(t, int64(0), off)

	// Spam many more M_GET(0) than the cap; drain the restreamed body each
	// round so the pipe never blocks the coordinator's writer.
	for i := 0; i < maxGetRepositions+5; i++ {
		require.NoError(t, WriteFrame(clientConn, CmdGET(n, sz, ts, 0)))
		// After the cap the server stops re-emitting a corrected header, so
		// only drain a fresh header+body while it still repositions.
		if i < maxGetRepositions {
			_, _, _, roff := readUntilFILE(t, clientConn)
			require.Equal(t, int64(0), roff)
			_ = readBodyN(t, clientConn, sz)
		}
	}

	// The file is still deliverable: ACK it and close.
	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err, "a bounded M_GET storm still completes cleanly")
	assert.Equal(t, 1, res.delivered)
}

// TestDuplexPlainGetAfterFullStream: the peer lets the whole eager body
// stream, then answers with M_GET(off) instead of M_GOT — the case the old
// engine ignored as a "pre-fallback probe", which stalls the transfer of the
// tail. FTS-1026: M_GET MUST force sending from the specified offset.
func TestDuplexPlainGetAfterFullStream(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file := mkFile("lateget0.pkt", 30000, 0xAA, 1700000000)
	const resumeAt = 10000
	_, fidoDone := runFidoExchange(t, serverConn, []FileToSend{file})

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	// Read the whole eager stream first, then request the resume.
	n, sz, ts, off := readUntilFILE(t, clientConn)
	require.Equal(t, int64(0), off)
	_ = readBodyN(t, clientConn, sz)
	require.NoError(t, WriteFrame(clientConn, CmdGET(n, sz, ts, resumeAt)))

	// The corrected header + tail must follow.
	_, _, _, off2 := readUntilFILE(t, clientConn)
	require.Equal(t, int64(resumeAt), off2)
	tail := readBodyN(t, clientConn, sz-resumeAt)
	require.Equal(t, file.Data[resumeAt:], tail)

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
	assert.Empty(t, res.skipped)
}
