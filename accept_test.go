package binkp

import (
	"testing"
	"time"
)

// TestAcceptFileSkip drives one inbound file through a session whose
// AcceptFile callback returns AcceptSkip: the body is never read, the peer
// receives M_GOT (ack-and-drop) so it commits the file from its outbound,
// and ReceiveFiles publishes nothing. The callback-capable receive path.
func TestAcceptFileSkip(t *testing.T) {
	var seen FileInfo
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		AcceptFile: func(info FileInfo) AcceptDecision {
			seen = info
			return AcceptSkip
		},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	fileData := []byte("payload we expect to be ack-and-dropped")
	const mtime = int64(1700000000)

	gotCh := make(chan *Frame, 1)
	go func() {
		// Server sends M_EOB first (it has nothing to send).
		if _, err := ReadFrame(clientConn); err != nil {
			return
		}
		// Offer a file. Do NOT pre-send the body: a skip must not require it.
		if err := WriteFrame(clientConn, CmdFILE("drop.me", int64(len(fileData)), mtime, 0)); err != nil {
			return
		}
		// Expect the server's ack-and-drop M_GOT, then close with EOB.
		f, err := ReadFrame(clientConn)
		if err != nil {
			return
		}
		gotCh <- f
		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files, "AcceptSkip must publish no files")

	select {
	case f := <-gotCh:
		require.True(t, f.Command)
		assert.EqualValues(t, M_GOT, f.Type, "AcceptSkip must send M_GOT (ack-and-drop)")
		name, sz, ts, perr := ParseGOT(f.Data)
		require.NoError(t, perr)
		assert.Equal(t, "drop.me", name)
		assert.Equal(t, int64(len(fileData)), sz)
		assert.Equal(t, mtime, ts)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ack-and-drop M_GOT")
	}

	assert.Equal(t, "drop.me", seen.Name, "callback should observe the announced name")
	assert.Equal(t, int64(len(fileData)), seen.Size)
}

// TestAcceptFileRefuse verifies AcceptRefuse sends M_SKIP (non-destructive
// decline — the peer keeps the file) and publishes nothing.
func TestAcceptFileRefuse(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		AcceptFile: func(FileInfo) AcceptDecision {
			return AcceptRefuse
		},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	fileData := []byte("payload we expect to be declined")
	const mtime = int64(1700000000)

	skipCh := make(chan *Frame, 1)
	go func() {
		if _, err := ReadFrame(clientConn); err != nil { // M_EOB
			return
		}
		if err := WriteFrame(clientConn, CmdFILE("keep.me", int64(len(fileData)), mtime, 0)); err != nil {
			return
		}
		f, err := ReadFrame(clientConn)
		if err != nil {
			return
		}
		skipCh <- f
		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files, "AcceptRefuse must publish no files")

	select {
	case f := <-skipCh:
		require.True(t, f.Command)
		assert.EqualValues(t, M_SKIP, f.Type, "AcceptRefuse must send M_SKIP")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for M_SKIP")
	}
}

// TestAcceptFileReceive confirms AcceptReceive is fully transparent: the
// file transfers and is published exactly as with no callback.
func TestAcceptFileReceive(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		AcceptFile: func(FileInfo) AcceptDecision {
			return AcceptReceive
		},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	fileData := []byte("normal file content received under AcceptReceive")

	go func() {
		if _, err := ReadFrame(clientConn); err != nil { // M_EOB
			return
		}
		_ = WriteFrame(clientConn, CmdFILE("ok.pkt", int64(len(fileData)), 1700000000, 0))
		_ = WriteFrame(clientConn, NewDataFrame(fileData[:20]))
		_ = WriteFrame(clientConn, NewDataFrame(fileData[20:]))
		_, _ = ReadFrame(clientConn) // M_GOT
		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, files, 1)
	assert.Equal(t, "ok.pkt", files[0].Name)
	assert.Equal(t, fileData, files[0].Data)
}
