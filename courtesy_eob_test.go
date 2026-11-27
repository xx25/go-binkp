package binkp

// Test coverage: the receive-only inbound path's closing empty
// batch ("courtesy EOB"). A binkp/1.1 peer that pushed files counts the
// batch as non-empty (binkd's empty-batch heuristic counts command
// frames both directions, not delivered files) and restarts after the
// dual-EOB, waiting for our second M_EOB — so the session-level facts the
// handler's courtesy decision consumes (InboundFileActivity, EOBReceived)
// and the ReceiveFiles + RestartSend(nil) sequence itself are pinned here
// at the frame level.

import (
	"testing"
	"time"
)

// TestReceiveOnlyCourtesySequence pins the fix's core wire shape: peer
// pushes one file, we ReceiveFiles (one M_EOB), then RestartSend(nil)
// emits the SECOND M_EOB and terminates on the peer's answering one. The
// peer observes exactly two M_EOBs from us.
func TestReceiveOnlyCourtesySequence(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "Server"))
	client := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	pushed := FileToSend{Name: "00000001.pkt", Data: []byte("peer-pushed mail, nothing queued back")}
	mtime := int64(1700000000)

	type peerResult struct {
		eobs int
		got  bool
		err  error
	}
	peerDone := make(chan peerResult, 1)
	go func() {
		var res peerResult
		if res.err = client.HandshakeClient(); res.err != nil {
			peerDone <- res
			return
		}
		// Push our file, close our batch.
		_ = WriteFrame(clientConn, CmdFILE(pushed.Name, int64(len(pushed.Data)), mtime, 0))
		_ = WriteFrame(clientConn, NewDataFrame(pushed.Data))
		_ = WriteFrame(clientConn, CmdEOB())
		// binkd-style: the batch had files, so after the dual-EOB we restart
		// and wait for the server's second M_EOB before finishing clean.
		_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			f, e := ReadFrame(clientConn)
			if e != nil {
				break
			}
			if !f.Command {
				continue
			}
			switch f.Type {
			case M_GOT:
				res.got = true
			case M_EOB:
				res.eobs++
				if res.eobs == 2 {
					// Answer the courtesy M_EOB, then read to EOF: no third
					// batch may follow an empty exchange.
					_ = WriteFrame(clientConn, CmdEOB())
				}
			}
		}
		peerDone <- res
	}()

	require.NoError(t, server.Handshake())
	require.True(t, server.SupportsBatchRestart())

	got, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.True(t, server.InboundFileActivity(), "a delivered offer latches activity")
	assert.True(t, server.EOBReceived(), "the peer closed its batch")

	// The courtesy round: empty send list, one restart batch, clean return.
	recv, delivered, _, err := server.RestartSend(nil)
	require.NoError(t, err)
	assert.Empty(t, recv)
	assert.Zero(t, delivered)
	assert.True(t, server.EOBReceived(),
		"the courtesy batch completed on the peer's answering M_EOB, not on a bare return")
	_ = serverConn.Close() // session over — release the peer's read loop

	pRes := <-peerDone
	require.NoError(t, pRes.err)
	assert.True(t, pRes.got, "the pushed file was ACKed")
	assert.Equal(t, 2, pRes.eobs, "exactly two M_EOBs: the receive batch and the courtesy batch")
}

// TestReceiveFilesRefusedOfferLatchesActivity pins defect 2 of the naive
// patch: an offer the operator refuse-list ack-drops produces NO entry in
// the returned files slice, but the peer counted its M_FILE — so
// InboundFileActivity must still latch, or the courtesy batch would be
// skipped exactly when the batch was refused-only.
func TestReceiveFilesRefusedOfferLatchesActivity(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "Server"))
	server.SetRefuseFiles([]string{"badfile.pkt"}, testRefuseMatcher())
	client := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	body := []byte("refused payload, never published")
	peerErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			peerErr <- err
			return
		}
		_ = WriteFrame(clientConn, CmdFILE("badfile.pkt", int64(len(body)), 1700000000, 0))
		_ = WriteFrame(clientConn, NewDataFrame(body))
		_ = WriteFrame(clientConn, CmdEOB())
		peerErr <- nil
	}()

	require.NoError(t, server.Handshake())
	files, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-peerErr)

	assert.Empty(t, files, "a refused offer publishes nothing")
	assert.True(t, server.InboundFileActivity(),
		"a refused offer still latches activity — the peer counted its M_FILE")
	assert.True(t, server.EOBReceived())
}

// TestReceiveFilesEmptyPollNoActivity pins the negative: a file-less poll
// (the peer's batch is only its M_EOB) must NOT latch activity — binkd
// counts 2 and terminates, so a courtesy batch would be aimed at a peer
// that already hung up.
func TestReceiveFilesEmptyPollNoActivity(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "Server"))
	client := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	peerErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			peerErr <- err
			return
		}
		_ = WriteFrame(clientConn, CmdEOB())
		peerErr <- nil
	}()

	require.NoError(t, server.Handshake())
	files, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-peerErr)

	assert.Empty(t, files)
	assert.False(t, server.InboundFileActivity(), "an empty poll latches nothing")
	assert.True(t, server.EOBReceived())
}

// TestReceiveFilesEOFWithoutEOB pins the EOBReceived gate's input: a peer
// that pushes a file and then vanishes WITHOUT closing its batch leaves
// ReceiveFiles with a nil error (the bare-EOF break — the recorded
// transferOK gap) and eobRecv false. The courtesy batch must not run
// against that socket, and EOBReceived is how the caller knows.
func TestReceiveFilesEOFWithoutEOB(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "Server"))
	client := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	body := []byte("pushed, then the peer vanished")
	peerErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			peerErr <- err
			return
		}
		_ = WriteFrame(clientConn, CmdFILE("00000001.pkt", int64(len(body)), 1700000000, 0))
		_ = WriteFrame(clientConn, NewDataFrame(body))
		// Wait for the M_GOT (so our ACK write is not racing the close),
		// then hang up WITHOUT an M_EOB: the batch is never finished.
		_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			f, e := ReadFrame(clientConn)
			if e != nil {
				break
			}
			if f.Command && f.Type == M_GOT {
				break
			}
		}
		_ = clientConn.Close()
		peerErr <- nil
	}()

	require.NoError(t, server.Handshake())
	files, err := server.ReceiveFiles()
	require.NoError(t, err, "the bare-EOF break returns nil error (current contract)")
	require.NoError(t, <-peerErr)

	require.Len(t, files, 1, "the file itself landed and was ACKed")
	assert.True(t, server.InboundFileActivity())
	assert.False(t, server.EOBReceived(),
		"the peer never finished the batch — the courtesy gate must see false")
}

// TestRestartSendEmptyReceivesPeerPush pins defect 1 of the naive patch at
// the pkg level: a file the peer pushes DURING the courtesy batch (binkd
// rescans its outbound right before it) must come back in
// RestartSend's received slice — it was M_GOT'd, so the peer dropped its
// copy; swallowing it would be silent mail loss.
func TestRestartSendEmptyReceivesPeerPush(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "Server"))
	client := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	first := []byte("batch-1 push")
	second := []byte("batch-2 push, arrived during the courtesy round")
	mtime := int64(1700000000)

	type peerResult struct {
		eobs int
		err  error
	}
	peerDone := make(chan peerResult, 1)
	go func() {
		var res peerResult
		if res.err = client.HandshakeClient(); res.err != nil {
			peerDone <- res
			return
		}
		_ = WriteFrame(clientConn, CmdFILE("00000001.pkt", int64(len(first)), mtime, 0))
		_ = WriteFrame(clientConn, NewDataFrame(first))
		_ = WriteFrame(clientConn, CmdEOB())
		_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			f, e := ReadFrame(clientConn)
			if e != nil {
				break
			}
			if !f.Command {
				continue
			}
			if f.Type != M_EOB {
				continue
			}
			res.eobs++
			switch res.eobs {
			case 2:
				// The courtesy M_EOB arrived. Our restarted batch has mail:
				// push it, then close the batch.
				_ = WriteFrame(clientConn, CmdFILE("00000002.pkt", int64(len(second)), mtime, 0))
				_ = WriteFrame(clientConn, NewDataFrame(second))
				_ = WriteFrame(clientConn, CmdEOB())
			case 3:
				// Batch 3 is empty on both sides: answer and we are done.
				_ = WriteFrame(clientConn, CmdEOB())
			}
		}
		peerDone <- res
	}()

	require.NoError(t, server.Handshake())
	got, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, got, 1)

	recv, delivered, _, err := server.RestartSend(nil)
	require.NoError(t, err)
	assert.Zero(t, delivered)
	require.Len(t, recv, 1, "the courtesy-batch push must be returned, not swallowed")
	assert.Equal(t, "00000002.pkt", recv[0].Name)
	assert.Equal(t, second, recv[0].Data)
	_ = serverConn.Close()

	pRes := <-peerDone
	require.NoError(t, pRes.err)
	assert.Equal(t, 3, pRes.eobs, "push during courtesy → one more restart, ending on the empty batch")
}

// TestExchangeFilesRefusedOfferStillRestarts pins the duplex-engine half
// of the same defect class: a batch whose ONLY event is
// a refused (ack-dropped) offer must still restart — the peer counted the
// M_FILE it sent and our M_GOT, so it restarts and waits for our second
// M_EOB exactly as in the delivered case. Mirrors
// TestExchangeFilesReceiveOnlyBatchRestarts with the offer refused.
func TestExchangeFilesRefusedOfferStillRestarts(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	fileData := []byte("refused on an empty poll")

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := fxWriteFile(serverConn, "badfile.pkt", fileData); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_GOT); err != nil { // ack-drop's M_GOT
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #1
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our restart M_EOB
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #2
			return err
		}
		return serverConn.Close()
	})

	client := NewSession(clientConn, fxClientConfig())
	client.SetRefuseFiles([]string{"badfile.pkt"}, testRefuseMatcher())
	require.NoError(t, client.HandshakeClient())

	received, delivered, _, err := client.ExchangeFiles(nil)
	require.NoError(t, err)
	require.NoError(t, <-fixErr)
	assert.Equal(t, 0, delivered)
	assert.Empty(t, received, "the refused offer publishes nothing")
	assert.True(t, client.InboundFileActivity(), "…but its M_FILE still latched activity")
}
