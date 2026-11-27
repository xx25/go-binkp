package binkp

import (
	"io"
	"net"
	"testing"
	"time"
)

// f11Cfg is a SessionConfig that advertises binkp/1.1 so the peer is
// recognised as §3-restart-capable (SupportsBatchRestart, options.go) — the
// loopback default otherwise parses no VER and falls back to 1.0.
func f11Cfg(addr, name string) SessionConfig {
	return SessionConfig{
		Addresses:        []string{addr},
		SystemName:       name,
		Version:          name + " binkp/1.1",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
}

// TestRestartSendSameSessionReply is the core same-session reply proof: a binkp/1.1
// peer pushes a file and waits for our reply in the SAME session. We receive
// the push (ReceiveFiles), then deliver the reply via RestartSend — the
// inbound mirror of ExchangeFiles' §3 restart. The peer must see the reply
// before the session closes (not on a next poll).
//
// The peer is hand-rolled (binkd-style lenient streaming receiver) rather than
// driven by our own ExchangeFiles: the receive-then-restart split is NOT
// batch-symmetric with a single client-side ExchangeFiles, whereas a real §3
// peer just streams — push, then receive the answering batch, ACK it, close
// the batch with its own M_EOB. That EOB is what lets RestartSend's
// everExchanged contract resolve to a clean return.
func TestRestartSendSameSessionReply(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "Server"))
	client := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	clientReq := FileToSend{Name: "00000001.pkt", Data: []byte("peer's AreaFix %LIST request")}
	serverReply := FileToSend{Name: "00000002.pkt", Data: []byte("our AreaFix answer, same session")}
	peerDone := restartPeer(client, clientConn, clientReq)

	require.NoError(t, server.Handshake())
	require.True(t, server.SupportsBatchRestart(), "peer advertised binkp/1.1")

	// First batch: receive the peer's pushed request.
	got, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, got, 1, "server received the peer's request")
	assert.Equal(t, clientReq.Name, got[0].Name)
	assert.Equal(t, clientReq.Data, got[0].Data)

	// Same session: send the reply via a §3 restart.
	sRecv, delivered, _, err := server.RestartSend([]FileToSend{serverReply})
	require.NoError(t, err)
	assert.Equal(t, 1, delivered, "reply ACKed by the peer in the same session")
	assert.Empty(t, sRecv, "peer pushed nothing during the restart")

	pRes := <-peerDone
	require.NoError(t, pRes.err)
	assert.Equal(t, serverReply.Name, pRes.replyName, "peer received our reply in the SAME session")
	assert.Equal(t, serverReply.Data, pRes.replyData)
}

// TestRestartSendPeerHangsUpUnderOurEOB pins the half-closed race
// from the WRITE side. The peer takes our reply, ACKs it, closes its batch
// and hangs up at once — while our closing M_EOB is still going out, so
// the write fails (EPIPE on loopback, ECONNRESET on a WAN) where the read
// side would have seen EOF. TestRestartSendSameSessionReply hit this 7
// times in 300 loaded runs (2026-11-02): the engine answered "write frame:
// broken pipe" for a transfer the peer had completed and requeued the
// reply for a resend. The write is failed here deterministically, and the
// peer's M_GOT, read after the failure, still counts the reply delivered.
func TestRestartSendPeerHangsUpUnderOurEOB(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(&eobWriteFails{Conn: serverConn}, f11Cfg("999:1/469@fidonet", "Server"))
	client := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	clientReq := FileToSend{Name: "00000001.pkt", Data: []byte("peer's AreaFix %LIST request")}
	serverReply := FileToSend{Name: "00000002.pkt", Data: []byte("our AreaFix answer, same session")}
	peerDone := restartPeer(client, clientConn, clientReq)

	require.NoError(t, server.Handshake())
	got, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, got, 1)

	sRecv, delivered, _, err := server.RestartSend([]FileToSend{serverReply})
	require.NoError(t, err, "a completed restart whose M_EOB hit the hung-up peer is a clean close")
	assert.Equal(t, 1, delivered, "the peer's M_GOT read after the failed write counts the reply")
	assert.Empty(t, sRecv)

	pRes := <-peerDone
	require.NoError(t, pRes.err)
	assert.Equal(t, serverReply.Name, pRes.replyName)
	assert.Equal(t, serverReply.Data, pRes.replyData)
}

// eobWriteFails is a server-side conn whose write of the SECOND bare M_EOB
// — the restart batch's, after ReceiveFiles' own — fails as a hung-up
// peer's socket would (a closed pipe stands in for EPIPE — the osfs gate
// keeps bare errno constants out of the tree), after the frame header the
// way a real failure lands mid-frame, while reads go on undisturbed.
type eobWriteFails struct {
	net.Conn
	eobs int
}

func (c *eobWriteFails) Write(p []byte) (int, error) {
	if len(p) == 1 && p[0] == M_EOB {
		c.eobs++
		if c.eobs == 2 {
			return 0, io.ErrClosedPipe
		}
	}
	return c.Conn.Write(p)
}

type peerResult struct {
	replyName string
	replyData []byte
	err       error
}

// restartPeer is the binkp/1.1 peer of the RestartSend tests: it pushes
// req and closes its batch, then stream-receives our reply, ACKs it,
// closes its restart batch and hangs up — as a real peer with nothing more
// does — so our restart drain gets EOF at once instead of idling out the
// post-EOB window.
func restartPeer(client *Session, clientConn net.Conn, req FileToSend) <-chan peerResult {
	mtime := int64(1700000000)
	peerDone := make(chan peerResult, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			peerDone <- peerResult{err: err}
			return
		}
		// Push our request, then close our batch with an M_EOB.
		_ = WriteFrame(clientConn, CmdFILE(req.Name, int64(len(req.Data)), mtime, 0))
		_ = WriteFrame(clientConn, NewDataFrame(req.Data))
		_ = WriteFrame(clientConn, CmdEOB())

		// Stream-receive everything the server sends. Collect the reply
		// file, ACK it, and once we have it close our restart batch with an
		// M_EOB so the server's RestartSend sees a dual-EOB and returns clean.
		var res peerResult
		var size, tm int64
		for {
			f, e := ReadFrame(clientConn)
			if e != nil {
				res.err = e
				break
			}
			if !f.Command {
				res.replyData = append(res.replyData, f.Data...)
				if size > 0 && int64(len(res.replyData)) >= size {
					_ = WriteFrame(clientConn, CmdGOT(res.replyName, size, tm))
					_ = WriteFrame(clientConn, CmdEOB()) // close our restart batch
					// Hang up after the reply (as a real peer does) so the
					// server's restart drain gets EOF and returns at once
					// instead of idling out the post-EOB window.
					_ = clientConn.Close()
					break
				}
				continue
			}
			switch f.Type {
			case M_FILE:
				name, sz, t, _, perr := ParseFILE(f.Data)
				if perr == nil {
					res.replyName, size, tm = name, sz, t
				}
			case M_GOT, M_EOB:
				// our request ACK / the server's batch EOB(s) — observed,
				// no action needed for this lenient peer
			}
		}
		peerDone <- res
	}()
	return peerDone
}

// TestRestartSendNoRestartForBinkp10 pins the critical gate: a binkp/1.0 peer
// (no §3) must make RestartSend a pure no-op — nothing sent (a late M_FILE
// would mis-frame a 1.0 peer) and no EOB-flag mutation. The handler relies on
// this guard as defense-in-depth behind its own SupportsBatchRestart() check
// so it never claims queued files it then can't deliver.
func TestRestartSendNoRestartForBinkp10(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	// NewSession defaults to remoteMajor=1, remoteMinor=0 → binkp/1.0.
	server := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "Server"))
	require.False(t, server.SupportsBatchRestart(), "default peer is binkp/1.0")

	recv, delivered, _, err := server.RestartSend([]FileToSend{
		{Name: "00000003.pkt", Data: []byte("must not be sent to a 1.0 peer")},
	})
	require.NoError(t, err)
	assert.Nil(t, recv)
	assert.Equal(t, 0, delivered)

	// Nothing must have been written to the wire: the peer end reads with a
	// short deadline and must time out with zero bytes.
	_ = clientConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 1)
	n, rerr := clientConn.Read(buf)
	assert.Zero(t, n, "no frame should reach a 1.0 peer")
	assert.Error(t, rerr, "read should time out — RestartSend sent nothing")
}
