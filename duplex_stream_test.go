package binkp

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A STREAMED FileToSend (Open set, Data nil) must behave exactly like an
// inline one through every send-position path: the M_FILE size, the NR
// -1 announce and the peer's M_GET resume offset, the premature-M_GOT
// guard, and delivery confirmation. Stage 3 review found four sites
// that still measured len(Data) — zero for a streamed file — which made
// every NR peer's M_GET read as foreign and stalled the session
//.

func streamedFile(t *testing.T, name string, size int, fill byte, mtime int64) (FileToSend, []byte) {
	t.Helper()
	data := bytes.Repeat([]byte{fill}, size)
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, data, 0o644))
	return FileToSend{
		Name: name, Size: int64(size), Mtime: time.Unix(mtime, 0),
		Open: func() (io.ReadSeekCloser, error) { return os.Open(path) },
	}, data
}

func TestDuplexStreamedFileNRResumeFromOffset(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file, data := streamedFile(t, "strmresm.pkt", 40000, 0x5E, 1700000001)
	const resume = 16384
	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))

	fidoDone := make(chan dpxResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			fidoDone <- dpxResult{err: err}
			return
		}
		r, d, _, e := fido.ExchangeFiles([]FileToSend{file})
		fidoDone <- dpxResult{r, d, e}
	}()

	peer := NewSession(clientConn, nrClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	h1 := dpxReadFrame(t, clientConn)
	n, sz, ts, off, err := ParseFILE(h1.Data)
	require.NoError(t, err)
	assert.Equal(t, int64(40000), sz, "M_FILE announces the streamed Size, not len(Data)")
	require.Equal(t, int64(-1), off)

	require.NoError(t, WriteFrame(clientConn, CmdGET(n, sz, ts, resume)))

	h2 := dpxReadFrame(t, clientConn)
	_, _, _, off2, err := ParseFILE(h2.Data)
	require.NoError(t, err)
	assert.Equal(t, int64(resume), off2, "the M_GET matched (size compared through Len) and the header carries the offset")
	suffix := readBodyN(t, clientConn, sz-resume)
	assert.Equal(t, data[resume:], suffix, "only the suffix from the resume offset is streamed")

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
}

func TestDuplexStreamedFilePrematureGotIsNotDelivery(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	file, data := streamedFile(t, "strmgot0.pkt", 40000, 0x11, 1700000002)
	fido := NewSession(serverConn, dpxCfg("999:1/469@fidonet", "Fido"))

	fidoDone := make(chan dpxResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			fidoDone <- dpxResult{err: err}
			return
		}
		r, d, _, e := fido.ExchangeFiles([]FileToSend{file})
		fidoDone <- dpxResult{r, d, e}
	}()

	peer := NewSession(clientConn, plainClientCfg("999:1/1042@fidonet", "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	h := dpxReadFrame(t, clientConn)
	n, sz, ts, off, err := ParseFILE(h.Data)
	require.NoError(t, err)
	assert.Equal(t, int64(40000), sz)
	assert.Equal(t, int64(0), off)

	// A premature M_GOT right after the header: with len(Data)==0 the guard
	// would have accepted it as "fully sent" and skipped the body.
	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	body := readBodyN(t, clientConn, sz)
	assert.Equal(t, data, body, "the body is streamed in full regardless of the early ACK")

	require.NoError(t, WriteFrame(clientConn, CmdGOT(n, sz, ts)))
	require.NoError(t, WriteFrame(clientConn, CmdEOB()))
	expectFidoEOB(t, clientConn)

	res := <-fidoDone
	require.NoError(t, res.err)
	assert.Equal(t, 1, res.delivered)
}
