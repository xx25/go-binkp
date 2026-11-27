package binkp

import (
	"bytes"
	"testing"
	"time"
)

// dpxCfg is a SessionConfig that advertises binkp/1.1 so the §3 batch-restart
// path is exercised. (The full-duplex engine is the only transfer engine.)
func dpxCfg(addr, name string) SessionConfig {
	return SessionConfig{
		Addresses:        []string{addr},
		SystemName:       name,
		Version:          name + " binkp/1.1",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
}

type dpxResult struct {
	received  []ReceivedFile
	delivered int
	err       error
}

// runDuplexPair handshakes a loopback pair (both full-duplex) and runs
// ExchangeFiles concurrently on each end, returning (serverResult, clientResult).
func runDuplexPair(t *testing.T, serverSend, clientSend []FileToSend) (dpxResult, dpxResult) {
	t.Helper()
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Server"))
	client := NewSession(clientConn, dpxCfg("999:1/1042@fidonet", "Client"))

	clientDone := make(chan dpxResult, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientDone <- dpxResult{err: err}
			return
		}
		recv, deliv, _, err := client.ExchangeFiles(clientSend)
		clientDone <- dpxResult{recv, deliv, err}
	}()

	require.NoError(t, server.Handshake())
	sRecv, sDeliv, _, sErr := server.ExchangeFiles(serverSend)
	return dpxResult{sRecv, sDeliv, sErr}, <-clientDone
}

func mkFile(name string, n int, fill byte, mtime int64) FileToSend {
	return FileToSend{Name: name, Data: bytes.Repeat([]byte{fill}, n), Mtime: time.Unix(mtime, 0)}
}

// TestDuplexBidirectional: both ends send one file and receive the other's, in
// one full-duplex session. The deadlock-fix scenario in miniature.
func TestDuplexBidirectional(t *testing.T) {
	clientFile := FileToSend{Name: "11111111.pkt", Data: []byte("client → server bytes"), Mtime: time.Unix(1700000000, 0)}
	serverFile := FileToSend{Name: "22222222.pkt", Data: []byte("server → client bytes"), Mtime: time.Unix(1700000001, 0)}

	srv, cli := runDuplexPair(t, []FileToSend{serverFile}, []FileToSend{clientFile})

	require.NoError(t, srv.err)
	assert.Equal(t, 1, srv.delivered, "server delivered its file")
	require.Len(t, srv.received, 1, "server received the client's file")
	assert.Equal(t, clientFile.Name, srv.received[0].Name)
	assert.Equal(t, clientFile.Data, srv.received[0].Data)

	require.NoError(t, cli.err)
	assert.Equal(t, 1, cli.delivered, "client delivered its file")
	require.Len(t, cli.received, 1, "client received the server's file")
	assert.Equal(t, serverFile.Name, cli.received[0].Name)
	assert.Equal(t, serverFile.Data, cli.received[0].Data)
}

// TestDuplexBidirectionalLarge: multi-chunk payloads (> sendChunkSize) in both
// directions concurrently — exercises chunked streaming + interleaved receive.
func TestDuplexBidirectionalLarge(t *testing.T) {
	const n = 50000 // > sendChunkSize (16384): 4 chunks each
	serverFile := mkFile("ssssssss.pkt", n, 0xAB, 1700000000)
	clientFile := mkFile("cccccccc.pkt", n, 0xCD, 1700000001)

	srv, cli := runDuplexPair(t, []FileToSend{serverFile}, []FileToSend{clientFile})

	require.NoError(t, srv.err)
	assert.Equal(t, 1, srv.delivered)
	require.Len(t, srv.received, 1)
	assert.Equal(t, clientFile.Data, srv.received[0].Data, "server received full multi-chunk file intact")

	require.NoError(t, cli.err)
	assert.Equal(t, 1, cli.delivered)
	require.Len(t, cli.received, 1)
	assert.Equal(t, serverFile.Data, cli.received[0].Data, "client received full multi-chunk file intact")
}

// TestDuplexMultipleFilesEachWay: several files per direction; confirms the
// per-file M_GOT gating advances the delivered prefix and all arrive in order.
func TestDuplexMultipleFilesEachWay(t *testing.T) {
	serverSend := []FileToSend{
		mkFile("s0000000.pkt", 100, 1, 1700000000),
		mkFile("s0000001.pkt", 20000, 2, 1700000001),
		mkFile("s0000002.pkt", 5, 3, 1700000002),
	}
	clientSend := []FileToSend{
		mkFile("c0000000.pkt", 30000, 9, 1700000010),
		mkFile("c0000001.pkt", 1, 8, 1700000011),
	}

	srv, cli := runDuplexPair(t, serverSend, clientSend)

	require.NoError(t, srv.err)
	assert.Equal(t, 3, srv.delivered)
	require.Len(t, srv.received, 2)
	assert.Equal(t, clientSend[0].Data, srv.received[0].Data)
	assert.Equal(t, clientSend[1].Data, srv.received[1].Data)

	require.NoError(t, cli.err)
	assert.Equal(t, 2, cli.delivered)
	require.Len(t, cli.received, 3)
	assert.Equal(t, serverSend[0].Data, cli.received[0].Data)
	assert.Equal(t, serverSend[2].Data, cli.received[2].Data)
}

// TestDuplexSendOnly: server sends, client only receives (client offers nothing).
func TestDuplexSendOnly(t *testing.T) {
	serverFile := mkFile("bbbbbbbb.su0", 40000, 0x5A, 1700000000)
	srv, cli := runDuplexPair(t, []FileToSend{serverFile}, nil)

	require.NoError(t, srv.err)
	assert.Equal(t, 1, srv.delivered)
	assert.Empty(t, srv.received)

	require.NoError(t, cli.err)
	assert.Equal(t, 0, cli.delivered, "client offered nothing")
	require.Len(t, cli.received, 1)
	assert.Equal(t, serverFile.Data, cli.received[0].Data)
}

// TestDuplexReceiveOnly: client sends, server only receives (server offers nothing).
func TestDuplexReceiveOnly(t *testing.T) {
	clientFile := mkFile("aaaaaaaa.mo0", 12345, 0x7E, 1700000000)
	srv, cli := runDuplexPair(t, nil, []FileToSend{clientFile})

	require.NoError(t, srv.err)
	assert.Equal(t, 0, srv.delivered)
	require.Len(t, srv.received, 1)
	assert.Equal(t, clientFile.Data, srv.received[0].Data)

	require.NoError(t, cli.err)
	assert.Equal(t, 1, cli.delivered)
	assert.Empty(t, cli.received)
}

// TestDuplexEmptyBothSides: neither end has files — a clean dual-EOB exchange
// with the §3 empty-exchange detector terminating the session.
func TestDuplexEmptyBothSides(t *testing.T) {
	srv, cli := runDuplexPair(t, nil, nil)
	require.NoError(t, srv.err)
	assert.Equal(t, 0, srv.delivered)
	assert.Empty(t, srv.received)
	require.NoError(t, cli.err)
	assert.Equal(t, 0, cli.delivered)
	assert.Empty(t, cli.received)
}

// TestDuplexZeroByteFile: a 0-byte file (M_FILE size=0, no data frames) still
// round-trips and is ACKed.
func TestDuplexZeroByteFile(t *testing.T) {
	empty := FileToSend{Name: "empty000.pkt", Data: []byte{}, Mtime: time.Unix(1700000000, 0)}
	srv, cli := runDuplexPair(t, nil, []FileToSend{empty})
	require.NoError(t, srv.err)
	require.Len(t, srv.received, 1)
	assert.Equal(t, "empty000.pkt", srv.received[0].Name)
	assert.Equal(t, int64(0), srv.received[0].Size)
	require.NoError(t, cli.err)
	assert.Equal(t, 1, cli.delivered)
}
