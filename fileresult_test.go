package binkp

import (
	"net"
	"sync"
	"testing"
	"time"
)

// resultRecorder captures FileResult terminals + progress deltas for
// the exactly-once tests.
type resultRecorder struct {
	mu        sync.Mutex
	accepted  int
	terminals []FileTerminal
	rxBytes   int64
}

func (r *resultRecorder) config(base SessionConfig) SessionConfig {
	base.AcceptFile = func(FileInfo) AcceptDecision {
		r.mu.Lock()
		r.accepted++
		r.mu.Unlock()
		return AcceptReceive
	}
	base.FileResult = func(_ FileInfo, t FileTerminal) {
		r.mu.Lock()
		r.terminals = append(r.terminals, t)
		r.mu.Unlock()
	}
	base.FileProgress = func(rx bool, d int64) {
		if rx {
			r.mu.Lock()
			r.rxBytes += d
			r.mu.Unlock()
		}
	}
	return base
}

func (r *resultRecorder) snapshot() (int, []FileTerminal, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.accepted, append([]FileTerminal(nil), r.terminals...), r.rxBytes
}

// TestFileResultCompletedClassic pins the happy-path pairing on the
// classic receive loop: one accepted offer, one FileCompleted, and
// FileProgress carrying the body bytes.
func TestFileResultCompletedClassic(t *testing.T) {
	rec := &resultRecorder{}
	config := rec.config(SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	})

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

	accepted, terminals, rx := rec.snapshot()
	assert.Equal(t, 1, accepted)
	assert.Equal(t, []FileTerminal{FileCompleted}, terminals,
		"exactly one terminal per accepted offer")
	assert.Equal(t, int64(len(fileData)), rx, "FileProgress must carry the body bytes")
}

// TestFileResultFailedMidStream pins the abort pairing: the peer dies
// mid-body → the accepted offer ends FileFailed, exactly once.
func TestFileResultFailedMidStream(t *testing.T) {
	rec := &resultRecorder{}
	config := rec.config(SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  1 * time.Second,
	})

	session, clientConn := testSession(t, config)
	defer session.Close()

	go func() {
		if _, err := ReadFrame(clientConn); err != nil { // M_EOB
			return
		}
		_ = WriteFrame(clientConn, CmdFILE("dead.pkt", 1000, 1700000000, 0))
		_ = WriteFrame(clientConn, NewDataFrame([]byte("only a fragment")))
		_ = clientConn.Close() // die mid-body
	}()

	_, err := session.ReceiveFiles()
	require.Error(t, err)

	accepted, terminals, _ := rec.snapshot()
	assert.Equal(t, 1, accepted)
	assert.Equal(t, []FileTerminal{FileFailed}, terminals)
}

// TestFileResultNotFiredForRefused pins the pairing boundary: an offer
// the refuse-list drops (ack-and-drop) is never "accepted", so no
// AcceptFile offer and no FileResult fire for it.
func TestFileResultNotFiredForRefused(t *testing.T) {
	rec := &resultRecorder{}
	config := rec.config(SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	})

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()
	session.SetRefuseFiles([]string{"virus.*"}, testRefuseMatcher())

	go func() {
		if _, err := ReadFrame(clientConn); err != nil { // M_EOB
			return
		}
		_ = WriteFrame(clientConn, CmdFILE("virus.zip", 10, 1700000000, 0))
		_, _ = ReadFrame(clientConn) // M_GOT (ack-and-drop)
		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files)

	accepted, terminals, _ := rec.snapshot()
	assert.Zero(t, accepted, "refuse-list runs before AcceptFile — no offer")
	assert.Empty(t, terminals, "no offer ⇒ no terminal")
}

// --- duplex-engine FileResult pairing (regression for the review's
// critical finding: the resume-decline and M_EOB-while-awaiting-resend
// paths cleared d.inFile WITHOUT firing a terminal, leaking the
// reservation forever) ------------------------------------------------

// dpxResultRecorder counts terminals across the duplex engine, safe for
// the session goroutine.
type dpxResultRecorder struct {
	mu        sync.Mutex
	accepted  int
	terminals []FileTerminal
}

func (r *dpxResultRecorder) wire(cfg SessionConfig) SessionConfig {
	cfg.AcceptFile = func(FileInfo) AcceptDecision {
		r.mu.Lock()
		r.accepted++
		r.mu.Unlock()
		return AcceptReceive
	}
	cfg.FileResult = func(_ FileInfo, t FileTerminal) {
		r.mu.Lock()
		r.terminals = append(r.terminals, t)
		r.mu.Unlock()
	}
	return cfg
}

func (r *dpxResultRecorder) get() (int, []FileTerminal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.accepted, append([]FileTerminal(nil), r.terminals...)
}

// runResumeDeclineFido runs a full-duplex Fido that has a partial for
// `file`, M_GETs the resume offset, then the peer declines with the
// given closing frames. It returns the terminal recorder. Mirrors
// TestDuplexResumeReceivePeerSkips / …PeerEOBs but with FileResult wired.
func runResumeDeclineFido(t *testing.T, file FileToSend, have int, closer func(clientConn net.Conn, mtime int64)) *dpxResultRecorder {
	t.Helper()
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	const peerKey = "999:1/1042@fidonet"
	store := newMemPartialStore()
	seedPartial(t, store, peerKey, file, have)

	rec := &dpxResultRecorder{}
	cfg := rec.wire(dpxCfg("999:1/469@fidonet", "Fido"))
	cfg.PartialStore = store
	fido := NewSession(serverConn, cfg)
	done := make(chan dpxResult, 1)
	go func() {
		if err := fido.Handshake(); err != nil {
			done <- dpxResult{err: err}
			return
		}
		fido.SetPeerKey(peerKey)
		r, d, _, e := fido.ExchangeFiles(nil)
		done <- dpxResult{r, d, e}
	}()

	peer := NewSession(clientConn, plainClientCfg(peerKey, "Peer"))
	require.NoError(t, peer.HandshakeClient())
	_ = clientConn.SetDeadline(time.Time{})

	mtime := file.Mtime.Unix()
	require.NoError(t, WriteFrame(clientConn, CmdFILE(file.Name, int64(len(file.Data)), mtime, 0)))
	getOff := waitForGet(t, clientConn, file.Name)
	require.Equal(t, int64(have), getOff)

	closer(clientConn, mtime)

	select {
	case res := <-done:
		require.NoError(t, res.err)
	case <-time.After(3 * time.Second):
		t.Fatal("fido did not complete after the peer declined the resume")
	}
	return rec
}

// TestDuplexFileResultResumeSkipNoLeak: the peer declines the resend
// with a matching M_SKIP. The accepted offer must produce exactly one
// terminal (FileAbandoned) — not zero (the leak).
func TestDuplexFileResultResumeSkipNoLeak(t *testing.T) {
	file := mkFile("skip0000.pkt", 30000, 0x22, 1700000013)
	rec := runResumeDeclineFido(t, file, 7000, func(conn net.Conn, mtime int64) {
		require.NoError(t, WriteFrame(conn, NewCommandFrame(M_SKIP, []byte(skipArg(file, mtime)))))
		require.NoError(t, WriteFrame(conn, CmdEOB()))
	})
	accepted, terminals := rec.get()
	assert.Equal(t, 1, accepted)
	assert.Equal(t, []FileTerminal{FileAbandoned}, terminals,
		"a declined resume must release its claim exactly once")
}

// TestDuplexFileResultResumeEOBNoLeak: the peer ends the batch (M_EOB)
// instead of resending. Same exactly-once requirement.
func TestDuplexFileResultResumeEOBNoLeak(t *testing.T) {
	file := mkFile("eobmid00.pkt", 30000, 0x66, 1700000017)
	rec := runResumeDeclineFido(t, file, 8000, func(conn net.Conn, _ int64) {
		require.NoError(t, WriteFrame(conn, CmdEOB()))
	})
	accepted, terminals := rec.get()
	assert.Equal(t, 1, accepted)
	assert.Equal(t, []FileTerminal{FileAbandoned}, terminals,
		"a resume ended by M_EOB must release its claim exactly once")
}
