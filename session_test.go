package binkp

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// memPartialStore is an in-memory PartialStore for exercising the Session
// resume path without a filesystem. It mirrors an on-disk store's semantics: Close persists
// the held bytes for a later resume; Finalize removes them.
type memPartialStore struct {
	mu     sync.Mutex
	data   map[string][]byte
	locked map[string]bool
}

func newMemPartialStore() *memPartialStore {
	return &memPartialStore{data: map[string][]byte{}, locked: map[string]bool{}}
}

func memKey(k PartialKey) string {
	return fmt.Sprintf("%s|%s|%d|%d", k.Peer, k.Name, k.Size, k.Time)
}

func (m *memPartialStore) Open(k PartialKey) (PartialWriter, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := memKey(k)
	if m.locked[id] {
		return nil, 0, fmt.Errorf("memPartialStore: %s busy", id)
	}
	have := m.data[id]
	if int64(len(have)) > k.Size {
		have = nil
		m.data[id] = nil
	}
	m.locked[id] = true
	return &memWriter{store: m, id: id, buf: append([]byte(nil), have...)}, int64(len(have)), nil
}

type memWriter struct {
	store *memPartialStore
	id    string
	buf   []byte
}

func (w *memWriter) Write(p []byte) (int, error) { w.buf = append(w.buf, p...); return len(p), nil }

func (w *memWriter) TruncateTo(n int64) error {
	if n < 0 || n > int64(len(w.buf)) {
		return fmt.Errorf("memWriter: truncate %d out of range (len %d)", n, len(w.buf))
	}
	w.buf = w.buf[:n]
	return nil
}

func (w *memWriter) Close() error {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	if w.store.locked[w.id] { // not yet finalized → keep bytes for resume
		w.store.data[w.id] = append([]byte(nil), w.buf...)
		w.store.locked[w.id] = false
	}
	return nil
}

func (w *memWriter) Finalize() ([]byte, string, error) {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	delete(w.store.data, w.id)
	w.store.locked[w.id] = false
	return w.buf, "", nil // in-RAM mock: bytes, no path
}

// testSession creates a client-server pipe and returns the server session + client conn.
func testSession(t *testing.T, config SessionConfig) (*Session, net.Conn) {
	t.Helper()
	serverConn, clientConn := net.Pipe()

	if config.HandshakeTimeout == 0 {
		config.HandshakeTimeout = 5 * time.Second
	}
	if config.TransferTimeout == 0 {
		config.TransferTimeout = 5 * time.Second
	}

	session := NewSession(serverConn, config)
	return session, clientConn
}

func TestHandshakeSuccess(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		Sysop:            "TestOp",
		Location:         "Test City",
		Version:          "Test/1.0",
		HandshakeTimeout: 5 * time.Second,
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	// Client sends handshake in background
	done := make(chan error, 1)
	go func() {
		// Read server info (drain M_NUL + M_ADR frames)
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				done <- err
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		// Send client info
		frames := []*Frame{
			CmdNUL("SYS", "RemoteBBS"),
			CmdNUL("ZYZ", "Remote Sysop"),
			CmdNUL("VER", "RemoteMailer/1.0"),
			CmdADR("999:1/1042@fidonet"),
			CmdPWD("-"),
		}
		for _, f := range frames {
			if err := WriteFrame(clientConn, f); err != nil {
				done <- err
				return
			}
		}

		// Read M_OK
		frame, err := ReadFrame(clientConn)
		if err != nil {
			done <- err
			return
		}
		if frame.Type != M_OK {
			done <- &net.OpError{Op: "handshake", Err: &net.DNSError{Err: "expected M_OK"}}
			return
		}

		done <- nil
	}()

	err := session.Handshake()
	require.NoError(t, err)

	err = <-done
	require.NoError(t, err)

	info := session.RemoteInfo()
	assert.Equal(t, "RemoteBBS", info.SystemName)
	assert.Equal(t, "Remote Sysop", info.Sysop)
	assert.Contains(t, info.Addresses, "999:1/1042@fidonet")
}

func TestHandshakeBadPassword(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042": "correct"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	go func() {
		// Drain server frames
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		// Send bad password
		WriteFrame(clientConn, CmdNUL("SYS", "BadNode"))
		WriteFrame(clientConn, CmdADR("999:1/1042@fidonet"))
		WriteFrame(clientConn, CmdPWD("wrong"))

		// Read response (M_ERR expected)
		ReadFrame(clientConn)
	}()

	err := session.Handshake()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "bad password")
}

func TestHandshakeNoPasswordConfigured(t *testing.T) {
	// No passwords configured - accept anything
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		// Passwords not set
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	go func() {
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		WriteFrame(clientConn, CmdNUL("SYS", "AnyNode"))
		WriteFrame(clientConn, CmdADR("999:1/9999@fidonet"))
		WriteFrame(clientConn, CmdPWD("whatever"))

		ReadFrame(clientConn) // M_OK
	}()

	err := session.Handshake()
	assert.NoError(t, err)
}

func TestHandshakeWildcardPasswordMatch(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"*": "global"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	go func() {
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		WriteFrame(clientConn, CmdNUL("SYS", "AnyNode"))
		WriteFrame(clientConn, CmdADR("999:1/9999@fidonet"))
		WriteFrame(clientConn, CmdPWD("global"))

		ReadFrame(clientConn) // M_OK
	}()

	err := session.Handshake()
	assert.NoError(t, err)
}

func TestHandshakeWildcardPasswordMismatch(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"*": "global"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	go func() {
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		WriteFrame(clientConn, CmdNUL("SYS", "AnyNode"))
		WriteFrame(clientConn, CmdADR("999:1/9999@fidonet"))
		WriteFrame(clientConn, CmdPWD("wrong"))

		ReadFrame(clientConn) // M_ERR
	}()

	err := session.Handshake()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "bad password")
}

func TestHandshakeCRAMMD5(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042": "correct"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	done := make(chan error, 1)
	go func() {
		challengeHex, err := readCRAMChallenge(clientConn)
		if err != nil {
			done <- err
			return
		}

		digest, err := cramMD5Digest("correct", challengeHex)
		if err != nil {
			done <- err
			return
		}

		if err := WriteFrame(clientConn, CmdNUL("SYS", "CRAMNode")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdADR("999:1/1042@fidonet")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdPWD("CRAM-MD5-"+digest)); err != nil {
			done <- err
			return
		}

		frame, err := ReadFrame(clientConn)
		if err != nil {
			done <- err
			return
		}
		if frame.Type != M_OK {
			done <- fmt.Errorf("expected M_OK, got %s", FrameTypeName(frame.Type))
			return
		}

		done <- nil
	}()

	err := session.Handshake()
	require.NoError(t, err)
	require.NoError(t, <-done)
}

func TestHandshakeCRAMMD5BadDigest(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042": "correct"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	done := make(chan error, 1)
	go func() {
		if _, err := readCRAMChallenge(clientConn); err != nil {
			done <- err
			return
		}

		if err := WriteFrame(clientConn, CmdNUL("SYS", "CRAMNode")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdADR("999:1/1042@fidonet")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdPWD("CRAM-MD5-00000000000000000000000000000000")); err != nil {
			done <- err
			return
		}

		frame, err := ReadFrame(clientConn)
		if err != nil {
			done <- err
			return
		}
		if frame.Type != M_ERR {
			done <- fmt.Errorf("expected M_ERR, got %s", FrameTypeName(frame.Type))
			return
		}

		done <- nil
	}()

	err := session.Handshake()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "bad password")
	require.NoError(t, <-done)
}

// TestHandshakePlaintextTolerantOfTrailingNUL pins the fix: a peer whose mailer ships the password as a NUL-terminated C string
// (trailing \x00 on the wire) authenticates, and the stored RemoteInfo
// password is canonicalised (NUL-free) at receipt — not deferred into the
// compare.
func TestHandshakePlaintextTolerantOfTrailingNUL(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042": "TestPw42"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				done <- err
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		if err := WriteFrame(clientConn, CmdNUL("SYS", "NULNode")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdADR("999:1/1042@fidonet")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdPWD("TestPw42\x00")); err != nil {
			done <- err
			return
		}

		frame, err := ReadFrame(clientConn)
		if err != nil {
			done <- err
			return
		}
		if frame.Type != M_OK {
			done <- fmt.Errorf("expected M_OK, got %s", FrameTypeName(frame.Type))
			return
		}
		done <- nil
	}()

	err := session.Handshake()
	require.NoError(t, err)
	require.NoError(t, <-done)
	assert.Equal(t, "TestPw42", session.RemoteInfo().Password)
}

// TestHandshakeCRAMMD5TolerantOfTrailingNUL pins the CRAM half of the same
// fix: the peer computes a correct digest for "TestPw42" but appends a
// trailing \x00 to the M_PWD payload. Trimming at receipt rescues the
// hex.DecodeString that would otherwise choke on the NUL, and the stored
// password is the canonical (NUL-free) "CRAM-MD5-<hex>".
func TestHandshakeCRAMMD5TolerantOfTrailingNUL(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042": "TestPw42"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	var sentPWD string
	done := make(chan error, 1)
	go func() {
		challengeHex, err := readCRAMChallenge(clientConn)
		if err != nil {
			done <- err
			return
		}

		digest, err := cramMD5Digest("TestPw42", challengeHex)
		if err != nil {
			done <- err
			return
		}
		sentPWD = "CRAM-MD5-" + digest

		if err := WriteFrame(clientConn, CmdNUL("SYS", "CRAMNULNode")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdADR("999:1/1042@fidonet")); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(clientConn, CmdPWD(sentPWD+"\x00")); err != nil {
			done <- err
			return
		}

		frame, err := ReadFrame(clientConn)
		if err != nil {
			done <- err
			return
		}
		if frame.Type != M_OK {
			done <- fmt.Errorf("expected M_OK, got %s", FrameTypeName(frame.Type))
			return
		}
		done <- nil
	}()

	err := session.Handshake()
	require.NoError(t, err)
	require.NoError(t, <-done)
	assert.Equal(t, sentPWD, session.RemoteInfo().Password)
}

// TestHandshakeRejectsEmbeddedNULInPassword pins the scope of the trim:
// embedded NULs are NOT silently truncated. "Xai6\x00Hah3" against the
// configured secret "TestPw42" must fail auth.
func TestHandshakeRejectsEmbeddedNULInPassword(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042": "TestPw42"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	go func() {
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		WriteFrame(clientConn, CmdNUL("SYS", "EmbeddedNULNode"))
		WriteFrame(clientConn, CmdADR("999:1/1042@fidonet"))
		WriteFrame(clientConn, CmdPWD("Xai6\x00Hah3"))

		ReadFrame(clientConn)
	}()

	err := session.Handshake()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "bad password")
}

// TestHandshakeRejectsLeadingNULInPassword pins the other end of the scope:
// leading NULs are NOT silently dropped. "\x00TestPw42" against the
// configured secret "TestPw42" must fail auth.
func TestHandshakeRejectsLeadingNULInPassword(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042": "TestPw42"},
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	go func() {
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}

		WriteFrame(clientConn, CmdNUL("SYS", "LeadingNULNode"))
		WriteFrame(clientConn, CmdADR("999:1/1042@fidonet"))
		WriteFrame(clientConn, CmdPWD("\x00TestPw42"))

		ReadFrame(clientConn)
	}()

	err := session.Handshake()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "bad password")
}

func TestReceiveFiles(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	// Simulate completed handshake by setting up session state directly
	session.remoteInfo.Addresses = []string{"999:1/1042"}
	session.remoteInfo.SystemName = "RemoteBBS"

	fileData := []byte("PKT file content here - this is test data")

	go func() {
		// Read our M_EOB first
		frame, err := ReadFrame(clientConn)
		if err != nil {
			return
		}
		_ = frame // M_EOB from server

		// Send a file
		WriteFrame(clientConn, CmdFILE("test.pkt", int64(len(fileData)), 1700000000, 0))

		// Send file data in chunks
		WriteFrame(clientConn, NewDataFrame(fileData[:20]))
		WriteFrame(clientConn, NewDataFrame(fileData[20:]))

		// Read M_GOT
		ReadFrame(clientConn)

		// Send EOB
		WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, files, 1)

	assert.Equal(t, "test.pkt", files[0].Name)
	assert.Equal(t, fileData, files[0].Data)
	assert.Equal(t, int64(len(fileData)), files[0].Size)
}

// TestReceiveFilesNROffsetRequest pins the FTS-1028 / binkp/1.1 §4
// conformance fix: an M_FILE "... -1" (the NR-mode offset request) MUST
// be answered with M_GET(...,0), and the peer's corrected M_FILE "... 0"
// resend MUST be received normally — all without the follow-up frames
// leaking to the outer loop (which would discard the DATA).
func TestReceiveFilesNROffsetRequest(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/1042"}

	const name = "bundle.su0"
	const mtime = int64(1700000000)
	fileData := []byte("resumable bundle payload negotiated via NR mode")

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			if _, err := ReadFrame(clientConn); err != nil { // our M_EOB
				return err
			}
			// Ask for the offset: M_FILE "... -1".
			if err := WriteFrame(clientConn, CmdFILE(name, int64(len(fileData)), mtime, -1)); err != nil {
				return err
			}
			// We MUST answer with M_GET(...,0).
			resp, err := ReadFrame(clientConn)
			if err != nil {
				return err
			}
			if !resp.Command || resp.Type != M_GET {
				return fmt.Errorf("expected M_GET, got %s", FrameTypeName(resp.Type))
			}
			gname, gsize, _, goff, perr := ParseGET(resp.Data)
			if perr != nil {
				return perr
			}
			if gname != name || gsize != int64(len(fileData)) || goff != 0 {
				return fmt.Errorf("unexpected M_GET args: name=%q size=%d off=%d", gname, gsize, goff)
			}
			// Resend the corrected M_FILE "... 0" then the data.
			if err := WriteFrame(clientConn, CmdFILE(name, int64(len(fileData)), mtime, 0)); err != nil {
				return err
			}
			if err := WriteFrame(clientConn, NewDataFrame(fileData[:10])); err != nil {
				return err
			}
			if err := WriteFrame(clientConn, NewDataFrame(fileData[10:])); err != nil {
				return err
			}
			if _, err := ReadFrame(clientConn); err != nil { // M_GOT
				return err
			}
			return WriteFrame(clientConn, CmdEOB())
		}()
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-errc)
	require.Len(t, files, 1)
	assert.Equal(t, name, files[0].Name)
	assert.Equal(t, fileData, files[0].Data)
}

// TestReceiveFilesNROffsetRequestRejectsBareData pins the misbehaving-peer
// branch: after we answer an NR offset request with M_GET, a peer that
// streams DATA instead of resending a corrected M_FILE is refused with
// M_ERR and surfaces an error — never silently dropped via the outer loop.
func TestReceiveFilesNROffsetRequestRejectsBareData(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/1042"}

	fileData := []byte("data with no corrected M_FILE header preceding it")

	// respc carries the frame type the peer reads back after misbehaving,
	// so the assertion is race-free (no shared variable across goroutines).
	respc := make(chan uint8, 1)
	go func() {
		defer close(respc)
		if _, err := ReadFrame(clientConn); err != nil { // our M_EOB
			return
		}
		if err := WriteFrame(clientConn, CmdFILE("oops.pkt", int64(len(fileData)), 1700000000, -1)); err != nil {
			return
		}
		resp, err := ReadFrame(clientConn) // M_GET
		if err != nil || resp.Type != M_GET {
			return
		}
		// Misbehave: bare DATA instead of the corrected M_FILE.
		if err := WriteFrame(clientConn, NewDataFrame(fileData)); err != nil {
			return
		}
		if f, err := ReadFrame(clientConn); err == nil { // expect M_ERR
			respc <- f.Type
		}
	}()

	files, err := session.ReceiveFiles()
	require.Error(t, err)
	assert.Empty(t, files)
	gotType, ok := <-respc
	require.True(t, ok, "peer should have received a response frame")
	assert.Equal(t, uint8(M_ERR), gotType, "expected M_ERR for bare data after M_GET")
}

// TestRecvOffsetRequestPushesBackForeignFrame is the regression for the
// interleaving bug: while we wait for the corrected M_FILE resend, a frame
// that belongs to an outer consumer — e.g. the M_GOT acking our own
// outbound file when an NR request is interleaved into sendFileWithReceive
// — must be parked in s.pending for that loop, never swallowed (which would
// strand the caller waiting for an ACK that already arrived → retry/dup).
func TestRecvOffsetRequestPushesBackForeignFrame(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			// Consume our M_GET(...,0).
			f, err := ReadFrame(clientConn)
			if err != nil {
				return err
			}
			if f.Type != M_GET {
				return fmt.Errorf("want M_GET, got %s", FrameTypeName(f.Type))
			}
			// Interleave the M_GOT for our outbound file instead of the
			// corrected resend.
			return WriteFrame(clientConn, CmdGOT("our-outbound.pkt", 999, 1700000000))
		}()
	}()

	// announced=-1 (NR request), have=0 → reconcileOffset sends M_GET(0)
	// and waits for the resolution frame.
	recvFrom, err := session.reconcileOffset("incoming.pkt", 5, 1700000000, -1, 0, &ramSink{})
	require.NoError(t, err)
	assert.Equal(t, sinkHandoff, recvFrom, "a foreign frame yields no body offset")
	require.NoError(t, <-errc)

	require.NotNil(t, session.pending, "foreign M_GOT must be pushed back, not swallowed")
	assert.Equal(t, uint8(M_GOT), session.pending.Type)
	gname, _, _, perr := ParseGOT(session.pending.Data)
	require.NoError(t, perr)
	assert.Equal(t, "our-outbound.pkt", gname, "the parked frame must be the outbound ACK")
}

// TestRecvOffsetRequestRejectsMismatchedResend pins Finding 2: a post-M_GET
// M_FILE for a DIFFERENT file (name/size/time mismatch) must not be accepted
// as the resend of the requested file — it is handed back to the outer loop.
func TestRecvOffsetRequestRejectsMismatchedResend(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			f, err := ReadFrame(clientConn)
			if err != nil {
				return err
			}
			if f.Type != M_GET {
				return fmt.Errorf("want M_GET, got %s", FrameTypeName(f.Type))
			}
			// An unrelated file, not the requested resend.
			return WriteFrame(clientConn, CmdFILE("unrelated.pkt", 42, 1700000000, 0))
		}()
	}()

	recvFrom, err := session.reconcileOffset("incoming.pkt", 5, 1700000000, -1, 0, &ramSink{})
	require.NoError(t, err)
	assert.Equal(t, sinkHandoff, recvFrom, "mismatched M_FILE must not be received as the resend")
	require.NoError(t, <-errc)

	require.NotNil(t, session.pending, "mismatched M_FILE must be pushed back for the outer loop")
	assert.Equal(t, uint8(M_FILE), session.pending.Type)
	pname, _, _, _, perr := ParseFILE(session.pending.Data)
	require.NoError(t, perr)
	assert.Equal(t, "unrelated.pkt", pname)
}

// TestReceiveFileResumeCooperative is the headline resume test: with 5
// bytes already held from an aborted session, a naive sender announcing
// offset 0 is told (M_GET) to resume from 5, resends from there, and the
// file completes byte-exact — only the 5-byte tail crossed the wire.
func TestReceiveFileResumeCooperative(t *testing.T) {
	const peer = "999:2/100@fidonet"
	const name = "bundle.su0"
	const mtime = int64(1700000000)
	const size = int64(10)

	store := newMemPartialStore()
	// Seed a prior session's 5 held bytes.
	w, have, err := store.Open(PartialKey{Peer: peer, Name: name, Size: size, Time: mtime})
	require.NoError(t, err)
	require.Equal(t, int64(0), have)
	_, _ = w.Write([]byte("hello"))
	require.NoError(t, w.Close())

	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
		PartialStore:    store,
	})
	defer session.Close()
	defer clientConn.Close()
	session.remoteInfo.Addresses = []string{peer}
	session.SetPeerKey(peer)

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			if _, err := ReadFrame(clientConn); err != nil { // our M_EOB
				return err
			}
			// Naive sender announces offset 0 though we hold 5.
			if err := WriteFrame(clientConn, CmdFILE(name, size, mtime, 0)); err != nil {
				return err
			}
			f, err := ReadFrame(clientConn) // expect M_GET(...,5)
			if err != nil {
				return err
			}
			if f.Type != M_GET {
				return fmt.Errorf("want M_GET, got %s", FrameTypeName(f.Type))
			}
			if _, _, _, off, perr := ParseGET(f.Data); perr != nil || off != 5 {
				return fmt.Errorf("want M_GET offset 5, got off=%d err=%v", off, perr)
			}
			// Cooperative resend from offset 5 — only the tail.
			if err := WriteFrame(clientConn, CmdFILE(name, size, mtime, 5)); err != nil {
				return err
			}
			if err := WriteFrame(clientConn, NewDataFrame([]byte("world"))); err != nil {
				return err
			}
			if _, err := ReadFrame(clientConn); err != nil { // M_GOT
				return err
			}
			return WriteFrame(clientConn, CmdEOB())
		}()
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-errc)
	require.Len(t, files, 1)
	assert.Equal(t, "helloworld", string(files[0].Data), "resumed file must be byte-exact")
}

// TestReceiveFileResumeSenderIgnoresMGet pins the no-wedge fallback: we
// hold 5 bytes and ask to resume from 5, but the sender ignores the M_GET
// and streams the whole file from 0. We discard the stale partial inline
// (truncate to 0) and receive the full file — no second M_GET, no timeout.
func TestReceiveFileResumeSenderIgnoresMGet(t *testing.T) {
	const peer = "999:2/100@fidonet"
	const name = "x.pkt"
	const mtime = int64(1700000000)
	const size = int64(10)

	store := newMemPartialStore()
	w, _, err := store.Open(PartialKey{Peer: peer, Name: name, Size: size, Time: mtime})
	require.NoError(t, err)
	_, _ = w.Write([]byte("hello"))
	require.NoError(t, w.Close())

	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
		PartialStore:    store,
	})
	defer session.Close()
	defer clientConn.Close()
	session.remoteInfo.Addresses = []string{peer}
	session.SetPeerKey(peer)

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			if _, err := ReadFrame(clientConn); err != nil { // our M_EOB
				return err
			}
			if err := WriteFrame(clientConn, CmdFILE(name, size, mtime, 0)); err != nil {
				return err
			}
			if _, err := ReadFrame(clientConn); err != nil { // consume M_GET(5), ignore it
				return err
			}
			// Stream the whole file from 0 instead of honouring the M_GET.
			if err := WriteFrame(clientConn, NewDataFrame([]byte("HELLOWORLD"))); err != nil {
				return err
			}
			if _, err := ReadFrame(clientConn); err != nil { // M_GOT
				return err
			}
			return WriteFrame(clientConn, CmdEOB())
		}()
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-errc)
	require.Len(t, files, 1)
	assert.Equal(t, "HELLOWORLD", string(files[0].Data), "stale partial discarded, full file received")
}

// TestReconcileOffsetMatchingSkipConsumed: an M_SKIP for the very file we
// asked to resume (the peer declining to resend it this session) is
// consumed — not parked — so an interleaved outbound send is not falsely
// failed by sendFileWithReceive's M_SKIP case.
func TestReconcileOffsetMatchingSkipConsumed(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			f, err := ReadFrame(clientConn) // our M_GET
			if err != nil {
				return err
			}
			if f.Type != M_GET {
				return fmt.Errorf("want M_GET, got %s", FrameTypeName(f.Type))
			}
			// Decline to resend THIS inbound file.
			return WriteFrame(clientConn, NewCommandFrame(M_SKIP, []byte("incoming.pkt 5 1700000000")))
		}()
	}()

	recvFrom, err := session.reconcileOffset("incoming.pkt", 5, 1700000000, -1, 0, &ramSink{})
	require.NoError(t, err)
	assert.Equal(t, sinkHandoff, recvFrom)
	require.NoError(t, <-errc)
	assert.Nil(t, session.pending, "a matching M_SKIP must be consumed, not parked for the outer loop")
}

// TestReconcileOffsetForeignSkipParked: an M_SKIP for a DIFFERENT file
// (e.g. our own interleaved outbound being skipped) is parked for the loop
// that owns it.
func TestReconcileOffsetForeignSkipParked(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			if _, err := ReadFrame(clientConn); err != nil { // our M_GET
				return err
			}
			return WriteFrame(clientConn, NewCommandFrame(M_SKIP, []byte("our-outbound.pkt 999 1700000000")))
		}()
	}()

	recvFrom, err := session.reconcileOffset("incoming.pkt", 5, 1700000000, -1, 0, &ramSink{})
	require.NoError(t, err)
	assert.Equal(t, sinkHandoff, recvFrom)
	require.NoError(t, <-errc)
	require.NotNil(t, session.pending, "a foreign M_SKIP must be parked")
	assert.Equal(t, uint8(M_SKIP), session.pending.Type)
}

// TestReconcileOffsetSkipTimeMismatchParked: an M_SKIP that matches our
// inbound file's name+size but a DIFFERENT timestamp is NOT our file (the
// partial key includes time) — it must be parked, not consumed.
func TestReconcileOffsetSkipTimeMismatchParked(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()

	errc := make(chan error, 1)
	go func() {
		errc <- func() error {
			if _, err := ReadFrame(clientConn); err != nil { // our M_GET
				return err
			}
			// Same name+size, different time → a different file.
			return WriteFrame(clientConn, NewCommandFrame(M_SKIP, []byte("incoming.pkt 5 1700000999")))
		}()
	}()

	recvFrom, err := session.reconcileOffset("incoming.pkt", 5, 1700000000, -1, 0, &ramSink{})
	require.NoError(t, err)
	assert.Equal(t, sinkHandoff, recvFrom)
	require.NoError(t, <-errc)
	require.NotNil(t, session.pending, "a same-name/size but different-time M_SKIP must be parked, not consumed")
	assert.Equal(t, uint8(M_SKIP), session.pending.Type)
}

// TestParseNULDetectsOptNR: an "OPT NR" advertisement (alone or among
// other OPT tokens, any case) latches s.peerNR; an OPT without NR doesn't.
func TestParseNULDetectsOptNR(t *testing.T) {
	s1, c1 := testSession(t, SessionConfig{})
	defer s1.Close()
	defer c1.Close()
	require.False(t, s1.peerNR)
	s1.parseNUL("OPT", "NR")
	assert.True(t, s1.peerNR, "OPT NR must set peerNR")

	s2, c2 := testSession(t, SessionConfig{})
	defer s2.Close()
	defer c2.Close()
	s2.parseNUL("OPT", "CRAM-MD5-deadbeef nr") // mixed + lowercase
	assert.True(t, s2.peerNR, "NR among other OPT tokens, case-insensitive, must set peerNR")

	s3, c3 := testSession(t, SessionConfig{})
	defer s3.Close()
	defer c3.Close()
	s3.parseNUL("OPT", "CRAM-MD5-deadbeef")
	assert.False(t, s3.peerNR, "OPT without NR must not set peerNR")
}

// TestReceiveFilesRefuseDirectMatch pins the direct
// name-match path: M_FILE iplist.lst arrives, the operator's pattern
// list contains "iplist.lst", we send M_GOT immediately without
// reading any DATA, and ReceiveFiles returns an empty slice so the
// handler publishes nothing. The "stray DATA in flight" race is
// covered by the outer loop's `if !frame.Command` arm; this test
// uses a controlled client that doesn't ship data, so the happy
// path is what we exercise here.
func TestReceiveFilesRefuseDirectMatch(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/715"}
	session.SetRefuseFiles([]string{"iplist.lst"}, testRefuseMatcher())

	const refusedName = "iplist.lst"
	const refusedSize = int64(35397)
	const refusedTime = int64(1779920119)

	gotChan := make(chan *Frame, 1)
	go func() {
		defer close(gotChan)
		// Drain our M_EOB.
		if _, err := ReadFrame(clientConn); err != nil {
			return
		}
		// Offer the file. Spec-wise we'd start streaming DATA right
		// after this — but if the receiver behaves correctly, M_GOT
		// arrives before our first DATA frame so we never need to
		// send one. Verifying the no-DATA behaviour matters: the
		// whole point of refusal is to avoid moving the payload over
		// the wire.
		_ = WriteFrame(clientConn, CmdFILE(refusedName, refusedSize, refusedTime, 0))
		// Read the M_GOT the session should have sent.
		f, err := ReadFrame(clientConn)
		if err == nil && f != nil {
			gotChan <- f
		}
		// End the batch so ReceiveFiles returns.
		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files,
		"refused inbound file must NOT appear in the returned slice — the bus would otherwise try to toss it")

	got := <-gotChan
	require.NotNil(t, got, "session must send M_GOT for the refused file so the peer drops it from outbound")
	require.True(t, got.Command, "expected a command frame in response to M_FILE")
	assert.Equal(t, uint8(M_GOT), got.Type, "refused file must be acknowledged with M_GOT, not M_SKIP — M_SKIP keeps it in the peer's outbound")
}

// TestReceiveFilesRefuseTICPairing pins the TIC-aware drop. A TIC
// arrives whose `File:` line names a payload that matches the
// refuse pattern. We must (a) M_GOT the TIC (so the peer drops it),
// (b) NOT publish the TIC, and (c) remember the payload name so the
// next M_FILE for it gets refused without reading bytes.
func TestReceiveFilesRefuseTICPairing(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/715"}
	session.SetRefuseFiles([]string{"iplist.lst"}, testRefuseMatcher())

	// Minimal TIC body: only the File: field matters for refuse
	// pairing. Other keywords are optional per FTS-5006 §2.2.
	ticBody := []byte("Area R50ROUTE\r\nFile iplist.lst\r\nFrom 999:1/715\r\n")
	const ticName = "1a2b3c4d.tic"

	gotChan := make(chan *Frame, 2)
	payloadGotChan := make(chan *Frame, 1)
	go func() {
		defer close(gotChan)
		defer close(payloadGotChan)
		// Drain our M_EOB.
		if _, err := ReadFrame(clientConn); err != nil {
			return
		}

		// (1) Offer the TIC; ship the body; expect M_GOT for the TIC.
		_ = WriteFrame(clientConn, CmdFILE(ticName, int64(len(ticBody)), 1779920000, 0))
		_ = WriteFrame(clientConn, NewDataFrame(ticBody))
		if f, err := ReadFrame(clientConn); err == nil {
			gotChan <- f
		}

		// (2) Now offer the payload. The pairing map should refuse
		// it BEFORE reading any DATA. Verify the response is M_GOT
		// without us shipping a body.
		_ = WriteFrame(clientConn, CmdFILE("iplist.lst", 35397, 1779920119, 0))
		if f, err := ReadFrame(clientConn); err == nil {
			payloadGotChan <- f
		}

		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files,
		"TIC and payload-after-TIC must both be refused — published slice should be empty")

	ticGot := <-gotChan
	require.NotNil(t, ticGot)
	assert.Equal(t, uint8(M_GOT), ticGot.Type,
		"TIC must be ACKed with M_GOT even though its payload triggers refusal — without ACK the peer reoffers it next session")

	payloadGot := <-payloadGotChan
	require.NotNil(t, payloadGot)
	assert.Equal(t, uint8(M_GOT), payloadGot.Type,
		"payload-after-TIC must be refused via M_GOT — either path (direct match on the same pattern, or per-session refusedPayloadsThisSession populated when the TIC was processed) is acceptable")
}

// TestReceiveFilesRefuseTICLFilePopulatesPairingMap exercises the
// pairing path specifically: the operator's pattern matches the
// TIC's long-filename (LFile) field but NOT the M_FILE name the
// payload arrives under. Without the per-session
// refusedPayloadsThisSession map, the direct-match check would miss
// the payload. With the map populated by the TIC processing, the
// payload's M_FILE is refused without reading its body.
func TestReceiveFilesRefuseTICLFilePopulatesPairingMap(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/715"}
	// Pattern targets the long-filename form only.
	session.SetRefuseFiles([]string{"iplist_long_name.lst"}, testRefuseMatcher())

	// TIC announces a payload via LFile that matches the pattern,
	// but the actual M_FILE arrives under the 8.3 File name.
	ticBody := []byte("Area R50ROUTE\r\nFile iplist.lst\r\nLfile iplist_long_name.lst\r\nFrom 999:1/715\r\n")
	const ticName = "deadbeef.tic"

	gotChan := make(chan *Frame, 2)
	payloadGotChan := make(chan *Frame, 1)
	go func() {
		defer close(gotChan)
		defer close(payloadGotChan)
		_, _ = ReadFrame(clientConn) // drain our M_EOB
		_ = WriteFrame(clientConn, CmdFILE(ticName, int64(len(ticBody)), 1779920000, 0))
		_ = WriteFrame(clientConn, NewDataFrame(ticBody))
		if f, err := ReadFrame(clientConn); err == nil {
			gotChan <- f
		}
		// Payload arrives under the SHORT (8.3) name — doesn't
		// match the pattern directly; only the pairing map can
		// catch this.
		_ = WriteFrame(clientConn, CmdFILE("iplist.lst", 35397, 1779920119, 0))
		if f, err := ReadFrame(clientConn); err == nil {
			payloadGotChan <- f
		}
		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files,
		"TIC and its LFile-named payload (delivered under 8.3 form) must both be dropped — pairing map carries the linkage")

	ticGot := <-gotChan
	require.NotNil(t, ticGot)
	assert.Equal(t, uint8(M_GOT), ticGot.Type)

	payloadGot := <-payloadGotChan
	require.NotNil(t, payloadGot)
	assert.Equal(t, uint8(M_GOT), payloadGot.Type,
		"payload's 8.3 M_FILE name doesn't match the LFile-targeted pattern directly; refusal must come from the pairing map populated when the TIC body was parsed")
}

// TestReceiveFilesNoRefuseListAccepts pins the negative case — an
// empty SetRefuseFiles call (or no call at all) leaves the receive
// path completely untouched. Regression guard for "did the refuse
// branch eat my normal file?"
func TestReceiveFilesNoRefuseListAccepts(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/715"}
	// Intentionally do NOT call SetRefuseFiles.

	body := []byte("ordinary file content")
	go func() {
		_, _ = ReadFrame(clientConn) // drain our M_EOB
		_ = WriteFrame(clientConn, CmdFILE("ordinary.zip", int64(len(body)), 1779920000, 0))
		_ = WriteFrame(clientConn, NewDataFrame(body))
		_, _ = ReadFrame(clientConn) // server's M_GOT
		_ = WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, files, 1)
	assert.Equal(t, "ordinary.zip", files[0].Name)
	assert.Equal(t, body, files[0].Data)
}

func readCRAMChallenge(conn net.Conn) (string, error) {
	var challengeHex string
	for i := 0; i < 20; i++ {
		frame, err := ReadFrame(conn)
		if err != nil {
			return "", err
		}
		if frame.Command && frame.Type == M_NUL {
			key, value := ParseNUL(frame.Data)
			if strings.EqualFold(key, "OPT") {
				// Use the production parser so this helper tracks the wire
				// form, whichever FTS-1027 shape it takes.
				if raw, _, ok := extractCRAMChallenge(value); ok {
					challengeHex = hex.EncodeToString(raw)
				}
			}
		}
		if frame.Command && frame.Type == M_ADR {
			break
		}
	}
	if challengeHex == "" {
		return "", fmt.Errorf("missing CRAM challenge")
	}
	return challengeHex, nil
}

func cramMD5Digest(password, challengeHex string) (string, error) {
	challenge, err := hex.DecodeString(challengeHex)
	if err != nil {
		return "", err
	}
	mac := hmac.New(md5.New, []byte(password))
	mac.Write(challenge)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func TestReceiveMultipleFiles(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/1042"}

	file1 := []byte("first PKT data")
	file2 := []byte("second PKT data - bundle")

	go func() {
		// Read M_EOB
		ReadFrame(clientConn)

		// File 1
		WriteFrame(clientConn, CmdFILE("00000001.pkt", int64(len(file1)), 1700000000, 0))
		WriteFrame(clientConn, NewDataFrame(file1))
		ReadFrame(clientConn) // M_GOT

		// File 2
		WriteFrame(clientConn, CmdFILE("00000002.mo0", int64(len(file2)), 1700000000, 0))
		WriteFrame(clientConn, NewDataFrame(file2))
		ReadFrame(clientConn) // M_GOT

		// EOB
		WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, files, 2)

	assert.Equal(t, "00000001.pkt", files[0].Name)
	assert.Equal(t, file1, files[0].Data)
	assert.Equal(t, "00000002.mo0", files[1].Name)
	assert.Equal(t, file2, files[1].Data)
}

func TestReceiveEmptySession(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}

	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	session.remoteInfo.Addresses = []string{"999:1/1042"}

	go func() {
		// Read M_EOB
		ReadFrame(clientConn)
		// Immediately send EOB (no files)
		WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files)
}

func TestNormalizeAddress(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"999:1/469@fidonet", "999:1/469"},
		{"999:1/469.0@FIDONET", "999:1/469"},
		{"999:1/469.0", "999:1/469"},
		{"999:1/469", "999:1/469"},
		{" 999:1/469 ", "999:1/469"},
	}

	for _, tt := range tests {
		got := normalizeAddress(tt.input)
		assert.Equal(t, tt.want, got, "for %q", tt.input)
	}
}

func TestNormalizeAddressExact(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"999:1/469@fidonet", "999:1/469@fidonet"},
		{"999:1/469.0@FIDONET", "999:1/469@fidonet"},
		{"999:1/469.0", "999:1/469"},
		{" 999:1/469@FsXNet ", "999:1/469@fsxnet"},
	}

	for _, tt := range tests {
		got := normalizeAddressExact(tt.input)
		assert.Equal(t, tt.want, got, "for %q", tt.input)
	}
}

func TestValidatePasswordExactDomainTakesPrecedence(t *testing.T) {
	session := &Session{
		config: SessionConfig{
			Passwords: map[string]string{
				"999:1/1042@fidonet": "fidopwd",
				"999:1/1042@fsxnet":  "fsxpwd",
				"999:1/1042":         "fallback",
			},
		},
		remoteInfo: NodeInfo{
			Addresses: []string{"999:1/1042@fsxnet"},
			Password:  "fsxpwd",
		},
	}

	require.NoError(t, session.validatePassword())

	session.remoteInfo.Password = "fallback"
	err := session.validatePassword()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bad password")
}

// TestPasswordExpectedSideByteExact pins the PR2-review fix: the
// configured session secret is matched byte-for-byte (pwauth.MatchSession
// does NOT trim it), so a peer whose secret differs only by whitespace is
// rejected by BOTH the plaintext and the CRAM-MD5 paths — never accepted
// by one and refused by the other. Before the fix, plaintext trimmed the
// expected side while CRAM (and outbound) hashed it raw, so a stored
// "s3cr3t " accepted plaintext "s3cr3t" yet rejected the same secret over
// CRAM (the inconsistency the reviewer flagged).
func TestPasswordExpectedSideByteExact(t *testing.T) {
	const stored = "s3cr3t " // configured secret carries a trailing space
	const peerSecret = "s3cr3t"
	const peer = "999:1/1042@fidonet"

	t.Run("plaintext rejects whitespace-differing secret", func(t *testing.T) {
		s := &Session{
			config:     SessionConfig{Passwords: map[string]string{peer: stored}},
			remoteInfo: NodeInfo{Addresses: []string{peer}, Password: peerSecret},
		}
		require.Error(t, s.validatePassword(),
			"expected secret must be byte-exact; trimming it accepts the wrong secret")
	})

	t.Run("CRAM rejects the same whitespace-differing secret", func(t *testing.T) {
		challenge := []byte("0123456789abcdef")
		mac := hmac.New(md5.New, []byte(peerSecret)) // peer hashes its spaceless secret
		mac.Write(challenge)
		resp := "CRAM-MD5-" + hex.EncodeToString(mac.Sum(nil))
		s := &Session{
			config:        SessionConfig{Passwords: map[string]string{peer: stored}},
			remoteInfo:    NodeInfo{Addresses: []string{peer}, Password: resp},
			cramChallenge: challenge,
		}
		require.Error(t, s.validatePassword(),
			"CRAM hashes the stored secret raw; plaintext and CRAM must agree")
	})
}

// TestStrongAuthenticated pins the invariant: StrongAuthenticated is true ONLY when a non-trivial configured secret
// was actually validated this session — never on accept-anything (empty
// password map) and never on a trivial ("-") secret. The inbound pickup
// flush gates on this, so a miswired (password-less) server must report
// false here.
func TestStrongAuthenticated(t *testing.T) {
	t.Run("non-trivial password matched ⇒ strong", func(t *testing.T) {
		s := &Session{
			config:     SessionConfig{Passwords: map[string]string{"999:1/1042@fidonet": "s3cr3t"}},
			remoteInfo: NodeInfo{Addresses: []string{"999:1/1042@fidonet"}, Password: "s3cr3t"},
		}
		require.NoError(t, s.validatePassword())
		assert.True(t, s.StrongAuthenticated())
	})

	t.Run("empty password map (accept-anything) ⇒ NOT strong", func(t *testing.T) {
		s := &Session{
			config:     SessionConfig{Passwords: map[string]string{}},
			remoteInfo: NodeInfo{Addresses: []string{"999:1/1042@fidonet"}, Password: "whatever"},
		}
		require.NoError(t, s.validatePassword())
		assert.False(t, s.StrongAuthenticated(),
			"accept-anything is not proof of identity — pickup must be refused")
	})

	t.Run("trivial '-' secret matched ⇒ NOT strong", func(t *testing.T) {
		s := &Session{
			config:     SessionConfig{Passwords: map[string]string{"999:1/1042@fidonet": "-"}},
			remoteInfo: NodeInfo{Addresses: []string{"999:1/1042@fidonet"}, Password: "-"},
		}
		require.NoError(t, s.validatePassword())
		assert.False(t, s.StrongAuthenticated())
	})
}

// loopbackPair starts a TCP listener on localhost and returns the server-
// accepted conn and the client-dialed conn. Real TCP is needed (rather than
// net.Pipe) because the protocol writes M_EOB without first reading from
// the peer; an unbuffered pipe deadlocks where TCP socket buffers absorb.
func loopbackPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, e := ln.Accept()
		ch <- accepted{c, e}
	}()

	client, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	require.NoError(t, err)

	got := <-ch
	require.NoError(t, got.err)
	return got.conn, client
}

// TestClientServerLoopbackNoPassword runs HandshakeClient + SendFiles against
// a real Handshake + ReceiveFiles over TCP loopback with no session password.
func TestClientServerLoopbackNoPassword(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	serverCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}

	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	payload := []byte("hello, world — this is the PKT bytes")
	files := []FileToSend{{Name: "12345678.pkt", Data: payload, Mtime: time.Unix(1700000000, 0)}}

	clientErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientErr <- err
			return
		}
		if _, err := client.SendFiles(files); err != nil {
			clientErr <- err
			return
		}
		clientErr <- nil
	}()

	require.NoError(t, server.Handshake())
	received, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-clientErr)

	require.Len(t, received, 1)
	assert.Equal(t, "12345678.pkt", received[0].Name)
	assert.Equal(t, payload, received[0].Data)
	assert.Equal(t, int64(len(payload)), received[0].Size)
	assert.Equal(t, "Client", server.RemoteInfo().SystemName)
}

// TestClientServerLoopbackCRAMMD5 verifies CRAM round-trips end to end: the
// server challenges with the bare "CRAM-MD5-<hex>" offer (the only form
// binkit, jnode and qico parse), the client computes
// HMAC-MD5(challenge, password), and the server validates it.
func TestClientServerLoopbackCRAMMD5(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	const password = "shared-secret"

	serverCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		Passwords:        map[string]string{"999:1/1042@fidonet": password},
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		SessionPassword:  password,
	}

	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	payload := []byte("auth required, here are some bytes")
	files := []FileToSend{{Name: "00000001.pkt", Data: payload}}

	clientErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientErr <- err
			return
		}
		if _, err := client.SendFiles(files); err != nil {
			clientErr <- err
			return
		}
		clientErr <- nil
	}()

	require.NoError(t, server.Handshake())
	received, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-clientErr)

	require.Len(t, received, 1)
	assert.Equal(t, payload, received[0].Data)
	// The client must have decoded the challenge into a digest, not echoed
	// plain "shared-secret"; the server offers MD5 alone, so CRAM-MD5.
	assert.True(t, strings.HasPrefix(strings.ToUpper(server.remoteInfo.Password), "CRAM-MD5-"),
		"client should have authenticated with CRAM-MD5 (the only algorithm offered), got %q", server.remoteInfo.Password)
}

// TestClientServerLoopbackBadPassword: server expects a password, client
// sends the wrong one. Server replies M_ERR; client's HandshakeClient must
// return that error.
func TestClientServerLoopbackBadPassword(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	serverCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		HandshakeTimeout: 5 * time.Second,
		Passwords:        map[string]string{"999:1/1042@fidonet": "right"},
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		HandshakeTimeout: 5 * time.Second,
		SessionPassword:  "wrong",
	}

	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	clientErr := make(chan error, 1)
	go func() {
		clientErr <- client.HandshakeClient()
	}()

	serverErr := server.Handshake()
	require.Error(t, serverErr, "server should reject bad password")

	select {
	case err := <-clientErr:
		require.Error(t, err, "client should see server's M_ERR")
		assert.Contains(t, err.Error(), "server rejected")
	case <-time.After(2 * time.Second):
		t.Fatal("client handshake did not return")
	}
}

// TestHandshakeClientRefusesPlaintextWhenRequireCRAM pins the
// downgrade gate: a client with RequireCRAMMD5=true and a non-trivial SessionPassword must abort
// the handshake with ErrCRAMMD5Required — before any M_PWD frame
// touches the wire — when the server's preamble carried no
// OPT CRAM-MD5-* challenge.
func TestHandshakeClientRefusesPlaintextWhenRequireCRAM(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		SessionPassword:  "shared-secret",
		RequireCRAMMD5:   true,
	}
	client := NewSession(clientConn, clientCfg)

	// Hand-rolled server: emits SYS + M_ADR with NO OPT CRAM-MD5-*,
	// then reads frames and records whether an M_PWD ever arrives.
	sawPWD := make(chan bool, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_ = WriteFrame(serverConn, CmdNUL("SYS", "DowngradeServer"))
		_ = WriteFrame(serverConn, CmdADR("999:1/469@fidonet"))
		got := false
		for {
			_ = serverConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			frame, err := ReadFrame(serverConn)
			if err != nil {
				break
			}
			if frame.Command && frame.Type == M_PWD {
				got = true
				break
			}
		}
		sawPWD <- got
	}()

	err := client.HandshakeClient()
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCRAMMD5Required)

	_ = clientConn.Close()
	<-serverDone
	assert.False(t, <-sawPWD, "client must not emit M_PWD when refusing plaintext downgrade")
}

// TestHandshakeClientAllowsNoSecretWhenRequireCRAM pins the
// trivial-value bypass: with RequireCRAMMD5=true but an empty
// SessionPassword (the no-password "-" convention), there is nothing
// to protect, so the gate must NOT fire and the handshake completes
// against a server that issues no CRAM challenge.
func TestHandshakeClientAllowsNoSecretWhenRequireCRAM(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	// No Passwords map ⇒ server accepts any and emits no OPT CRAM-MD5-*.
	serverCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		RequireCRAMMD5:   true, // gate on, but no secret to protect
	}

	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	payload := []byte("no secret, gate is a no-op")
	files := []FileToSend{{Name: "00000002.pkt", Data: payload}}

	clientErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientErr <- err
			return
		}
		if _, err := client.SendFiles(files); err != nil {
			clientErr <- err
			return
		}
		clientErr <- nil
	}()

	require.NoError(t, server.Handshake())
	received, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-clientErr)

	require.Len(t, received, 1)
	assert.Equal(t, payload, received[0].Data)
	// The client sent the "-" no-password convention, not plaintext.
	assert.Equal(t, "-", server.remoteInfo.Password)
}

// TestSendFilesReturnsPartialDeliveredOnMidBatchFailure proves the
// load-bearing contract for the dialer: if file 1 received M_GOT but
// file 2's transfer dies mid-stream, SendFiles returns (1, error) —
// the prefix count of files the peer ACKed. The dialer relies on this
// to DELETE the rows the peer already owns (rows[:1]) rather than
// re-enqueuing them and producing duplicate deliveries.
func TestSendFilesReturnsPartialDeliveredOnMidBatchFailure(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  3 * time.Second,
	}
	client := NewSession(clientConn, clientCfg)

	// Hand-rolled "server" that accepts handshake, ACKs the first file,
	// then closes the connection mid-stream. Drives the protocol directly
	// so we have precise control over what the client sees.
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_ = WriteFrame(serverConn, CmdNUL("SYS", "PartialServer"))
		_ = WriteFrame(serverConn, CmdADR("999:1/469@fidonet"))

		// Drain client M_NUL/M_ADR/M_PWD until M_PWD seen.
		gotPWD := false
		for !gotPWD {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_PWD {
				gotPWD = true
			}
		}
		_ = WriteFrame(serverConn, CmdOK())

		// Read M_FILE and data for file 1, then send M_GOT.
		var file1Header *Frame
		for {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_FILE {
				file1Header = frame
				break
			}
		}
		name, size, mtime, _, _ := ParseFILE(file1Header.Data)
		var got int64
		for got < size {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if !frame.Command {
				got += int64(len(frame.Data))
			}
		}
		_ = WriteFrame(serverConn, CmdGOT(name, size, mtime))

		// Read the next M_FILE (file 2 announcement) so the client gets
		// past CmdFILE before we drop it. Then close abruptly mid-data.
		for {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_FILE {
				break
			}
		}
		_ = serverConn.Close()
	}()

	type result struct {
		delivered int
		err       error
	}
	clientErr := make(chan result, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientErr <- result{0, err}
			return
		}
		// Make file 2 chunky enough that we'll definitely see the close
		// while the client is still sending data, not after.
		bigPayload := make([]byte, sendChunkSize*4)
		for i := range bigPayload {
			bigPayload[i] = byte(i % 256)
		}
		files := []FileToSend{
			{Name: "file-1.pkt", Data: []byte("first file"), Mtime: time.Unix(1, 0)},
			{Name: "file-2.pkt", Data: bigPayload, Mtime: time.Unix(2, 0)},
		}
		delivered, err := client.SendFiles(files)
		clientErr <- result{delivered, err}
	}()

	select {
	case res := <-clientErr:
		require.Error(t, res.err, "SendFiles must return an error when the server closes mid-batch")
		require.Equal(t, 1, res.delivered,
			"exactly the prefix that received M_GOT before the close should count as delivered")
	case <-time.After(10 * time.Second):
		t.Fatal("client SendFiles did not return")
	}

	<-serverDone
}

// TestSendFilesIgnoresStaleMGOT proves the validation we added to
// sendFile: an M_GOT whose filename/size don't match the file we just
// sent must be ignored (not treated as the ack we were waiting for).
// Otherwise a stale ack would prematurely "deliver" the wrong file.
func TestSendFilesIgnoresStaleMGOT(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  3 * time.Second,
	}
	client := NewSession(clientConn, clientCfg)

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_ = WriteFrame(serverConn, CmdNUL("SYS", "StaleAckServer"))
		_ = WriteFrame(serverConn, CmdADR("999:1/469@fidonet"))
		gotPWD := false
		for !gotPWD {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_PWD {
				gotPWD = true
			}
		}
		_ = WriteFrame(serverConn, CmdOK())

		// Read the M_FILE header + drain data for the real file.
		var fileHdr *Frame
		for {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_FILE {
				fileHdr = frame
				break
			}
		}
		name, size, mtime, _, _ := ParseFILE(fileHdr.Data)
		var got int64
		for got < size {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if !frame.Command {
				got += int64(len(frame.Data))
			}
		}
		// Send a STALE M_GOT first (different filename), then the correct one.
		// The client must ignore the stale one and accept the second.
		_ = WriteFrame(serverConn, CmdGOT("not-our-file.pkt", 999, 0))
		_ = WriteFrame(serverConn, CmdGOT(name, size, mtime))

		// Drain client EOB.
		for {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_EOB {
				_ = WriteFrame(serverConn, CmdEOB())
				return
			}
		}
	}()

	type result struct {
		delivered int
		err       error
	}
	clientErr := make(chan result, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientErr <- result{0, err}
			return
		}
		files := []FileToSend{
			{Name: "real.pkt", Data: []byte("payload bytes"), Mtime: time.Unix(1, 0)},
		}
		delivered, err := client.SendFiles(files)
		clientErr <- result{delivered, err}
	}()

	select {
	case res := <-clientErr:
		require.NoError(t, res.err, "stale ACK followed by correct ACK must succeed")
		require.Equal(t, 1, res.delivered)
	case <-time.After(10 * time.Second):
		t.Fatal("client SendFiles did not return")
	}

	<-serverDone
}

// --- ExchangeFiles bidirectional transfer ---

// TestExchangeFilesBidirectional: both sides offer a file, both
// sides receive the counterpart, both terminate on M_EOB. This is
// the load-bearing test — it proves ExchangeFiles can both send
// and receive in one pass, which is what enables a point to push
// netmail to its boss and pull echomail back in the same session.
func TestExchangeFilesBidirectional(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	serverCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	clientFile := FileToSend{Name: "11111111.pkt", Data: []byte("client → server bytes")}
	serverFile := FileToSend{Name: "22222222.pkt", Data: []byte("server → client bytes")}

	type result struct {
		received  []ReceivedFile
		delivered int
		err       error
	}
	clientDone := make(chan result, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientDone <- result{err: err}
			return
		}
		recv, deliv, _, err := client.ExchangeFiles([]FileToSend{clientFile})
		clientDone <- result{recv, deliv, err}
	}()

	require.NoError(t, server.Handshake())
	sRecv, sDeliv, _, err := server.ExchangeFiles([]FileToSend{serverFile})
	require.NoError(t, err)
	assert.Equal(t, 1, sDeliv, "server delivered its file")
	require.Len(t, sRecv, 1, "server received the client's file")
	assert.Equal(t, clientFile.Name, sRecv[0].Name)
	assert.Equal(t, clientFile.Data, sRecv[0].Data)

	cRes := <-clientDone
	require.NoError(t, cRes.err)
	assert.Equal(t, 1, cRes.delivered, "client delivered its file")
	require.Len(t, cRes.received, 1, "client received the server's file")
	assert.Equal(t, serverFile.Name, cRes.received[0].Name)
	assert.Equal(t, serverFile.Data, cRes.received[0].Data)
}

// TestExchangeFilesClientReceiveOnly: client sends nothing, server
// offers one bundle. This is the point/boss soak-test scenario —
// the point dials the boss with an empty outbound queue but pulls
// the boss's queued mail.
func TestExchangeFilesClientReceiveOnly(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	serverCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	bossOffer := FileToSend{Name: "bbbbbbbb.su0", Data: []byte("bundle bytes from boss")}

	type result struct {
		received  []ReceivedFile
		delivered int
		err       error
	}
	clientDone := make(chan result, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientDone <- result{err: err}
			return
		}
		recv, deliv, _, err := client.ExchangeFiles(nil) // empty poll
		clientDone <- result{recv, deliv, err}
	}()

	require.NoError(t, server.Handshake())
	_, sDeliv, _, err := server.ExchangeFiles([]FileToSend{bossOffer})
	require.NoError(t, err)
	assert.Equal(t, 1, sDeliv)

	cRes := <-clientDone
	require.NoError(t, cRes.err)
	assert.Equal(t, 0, cRes.delivered, "client offered nothing")
	require.Len(t, cRes.received, 1, "client must receive boss's bundle")
	assert.Equal(t, bossOffer.Name, cRes.received[0].Name)
	assert.Equal(t, bossOffer.Data, cRes.received[0].Data)
}

// TestExchangeFilesClientSendOnly: client offers files, server
// offers nothing. Same shape as classic SendFiles, just through
// ExchangeFiles. Confirms backward-compatible send-only behaviour.
func TestExchangeFilesClientSendOnly(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	})
	client := NewSession(clientConn, SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	})

	cFile := FileToSend{Name: "cccccccc.pkt", Data: []byte("client-only payload")}

	type result struct {
		received  []ReceivedFile
		delivered int
		err       error
	}
	clientDone := make(chan result, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientDone <- result{err: err}
			return
		}
		recv, deliv, _, err := client.ExchangeFiles([]FileToSend{cFile})
		clientDone <- result{recv, deliv, err}
	}()

	require.NoError(t, server.Handshake())
	sRecv, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.Len(t, sRecv, 1)
	assert.Equal(t, cFile.Data, sRecv[0].Data)

	cRes := <-clientDone
	require.NoError(t, cRes.err)
	assert.Equal(t, 1, cRes.delivered)
	assert.Empty(t, cRes.received)
}

// TestExchangeFilesInterleavedReceiveBetweenSends: client sends two
// files; the server offers a file between the two M_GOTs the client
// is waiting for. The receive happens inside sendFileWithReceive's
// waitForGOT loop, not the post-EOB drain. Proves the "receive
// during waitForGOT" path works for the interleave-between-our-
// sends case.
func TestExchangeFilesInterleavedReceiveBetweenSends(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	})
	client := NewSession(clientConn, SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	})

	cFiles := []FileToSend{
		{Name: "aaaa.pkt", Data: []byte("first client file")},
		{Name: "bbbb.pkt", Data: []byte("second client file")},
	}
	sFiles := []FileToSend{
		{Name: "ssss.pkt", Data: []byte("server interleave")},
	}

	type result struct {
		received  []ReceivedFile
		delivered int
		err       error
	}
	clientDone := make(chan result, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientDone <- result{err: err}
			return
		}
		recv, deliv, _, err := client.ExchangeFiles(cFiles)
		clientDone <- result{recv, deliv, err}
	}()

	require.NoError(t, server.Handshake())
	sRecv, sDeliv, _, err := server.ExchangeFiles(sFiles)
	require.NoError(t, err)
	assert.Equal(t, 1, sDeliv)
	require.Len(t, sRecv, 2)

	cRes := <-clientDone
	require.NoError(t, cRes.err)
	assert.Equal(t, 2, cRes.delivered)
	require.Len(t, cRes.received, 1)
	assert.Equal(t, sFiles[0].Data, cRes.received[0].Data)
}

// TestExchangeFilesReturnsReceivedOnError pins the publish-after-ACK contract: when
// ExchangeFiles receives an inbound file and then encounters a
// transfer error, the returned `received` slice contains the file
// even though err is non-nil. A caller's accounting depends on
// this — it must publish those files (which the peer M_GOT'd
// inside the session) before surfacing the err to its outbound
// row-accounting path.
//
// Scenario: server handshakes, manually writes M_FILE + M_DATA
// for one bundle, reads the client's M_GOT, then writes M_ERR
// (no M_EOB). Client's ExchangeFiles drain reads M_FILE →
// receiveFile (appends to received) → reads M_ERR → returns
// (received=[bundle], delivered=0, err=non-nil).
func TestExchangeFilesReturnsReceivedOnError(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	bundleName := "eeeeffff.su0"
	bundleData := []byte("bundle that survives a session abort")

	serverDone := make(chan error, 1)
	go func() {
		serverCfg := SessionConfig{
			Addresses:        []string{"999:1/469@fidonet"},
			SystemName:       "Server",
			HandshakeTimeout: 5 * time.Second,
			TransferTimeout:  5 * time.Second,
		}
		server := NewSession(serverConn, serverCfg)
		if err := server.Handshake(); err != nil {
			serverDone <- err
			return
		}
		// Send the bundle frames directly. The client's
		// ExchangeFiles drain (post our M_EOB, which we never
		// send) handles M_FILE.
		if err := WriteFrame(serverConn, CmdFILE(bundleName, int64(len(bundleData)), time.Now().Unix(), 0)); err != nil {
			serverDone <- err
			return
		}
		if err := WriteFrame(serverConn, NewDataFrame(bundleData)); err != nil {
			serverDone <- err
			return
		}
		// Wait for the client's M_GOT for the bundle before aborting, so the
		// bundle's ACK is on the wire (and thus published) under BOTH engines.
		// A single ReadFrame is not enough for the duplex client: it offered no
		// files, so it emits its M_EOB before the bundle's M_GOT, and aborting on
		// the M_EOB would race the ACK (the duplex engine publishes a received
		// file only once its M_GOT reaches the wire). Drain until the M_GOT lands.
		for {
			f, err := ReadFrame(serverConn)
			if err != nil {
				serverDone <- err
				return
			}
			if f.Command && f.Type == M_GOT {
				break
			}
		}
		// Write M_ERR to abort. Client's drain returns with the
		// bundle already appended to `received`.
		if err := WriteFrame(serverConn, NewCommandFrame(M_ERR, []byte("simulated mid-session abort"))); err != nil {
			serverDone <- err
			return
		}
		serverDone <- nil
	}()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	}
	client := NewSession(clientConn, clientCfg)
	require.NoError(t, client.HandshakeClient())

	received, delivered, _, err := client.ExchangeFiles(nil)
	require.Error(t, err, "session abort must surface an error")
	assert.Contains(t, err.Error(), "simulated mid-session abort")
	assert.Equal(t, 0, delivered, "we offered no files")
	require.Len(t, received, 1,
		"publish-after-ACK invariant: received bundle must be present in the returned slice even though session errored")
	assert.Equal(t, bundleName, received[0].Name)
	assert.Equal(t, bundleData, received[0].Data)

	require.NoError(t, <-serverDone)
}

// --- late CRAM-MD5 option tolerance ---

// runScriptedServerHandshake performs a minimal server-side
// handshake using raw frames: writes the supplied script (a
// sequence of frames) and then reads client frames until M_PWD
// arrives. Returns the client's M_PWD payload so tests can
// inspect whether the client computed a CRAM-MD5 response or
// fell back to plaintext.
//
// `before` and `after` are written before and after the M_ADR
// frame respectively. This is the key: tests can put the OPT
// CRAM-MD5-* frame in `after` to simulate peers that send it
// post-M_ADR.
func runScriptedServerHandshake(t *testing.T, conn net.Conn, before, after []*Frame) string {
	t.Helper()
	// Write M_NUL preamble (SYS etc.) — bare minimum the client
	// expects.
	require.NoError(t, WriteFrame(conn, CmdNUL("SYS", "ScriptedServer")))
	for _, f := range before {
		require.NoError(t, WriteFrame(conn, f))
	}
	require.NoError(t, WriteFrame(conn, CmdADR("999:1/469@fidonet")))
	for _, f := range after {
		require.NoError(t, WriteFrame(conn, f))
	}

	// Read client frames; pull out M_PWD.
	var pwd string
	deadline := time.Now().Add(5 * time.Second)
	_ = conn.SetReadDeadline(deadline)
	for {
		frame, err := ReadFrame(conn)
		if err != nil {
			t.Fatalf("server read failed before M_PWD: %v", err)
		}
		if !frame.Command {
			continue
		}
		if frame.Type == M_PWD {
			pwd = string(frame.Data)
			break
		}
		// Ignore M_NUL, M_ADR, etc. from client side.
	}
	// Send M_OK so the client's awaitHandshakeResult can return.
	_ = WriteFrame(conn, NewCommandFrame(M_OK, []byte("welcome")))
	return pwd
}

// TestLateCRAMChallengeCapturedAfterMADR pins the M3 round-3 fix:
// when the server sends OPT CRAM-MD5-* AFTER its M_ADR, the
// client's post-M_ADR peek must capture the challenge before
// computing M_PWD. Otherwise we'd send plaintext (or "-") which
// fails CRAM-MD5-only peers.
func TestLateCRAMChallengeCapturedAfterMADR(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	const challengeHex = "deadbeefcafe1234"
	const password = "shared-secret"

	pwdCh := make(chan string, 1)
	go func() {
		pwdCh <- runScriptedServerHandshake(t, serverConn, nil, []*Frame{
			CmdNUL("OPT", "CRAM-MD5-"+challengeHex),
		})
	}()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		SessionPassword:  password,
		PostADRPeek:      300 * time.Millisecond,
	}
	client := NewSession(clientConn, clientCfg)
	require.NoError(t, client.HandshakeClient())

	pwd := <-pwdCh
	assert.True(t, strings.HasPrefix(pwd, "CRAM-MD5-"),
		"client must have captured the post-M_ADR challenge and computed a CRAM-MD5 digest; got %q", pwd)

	// Compute the expected digest and compare.
	expected, err := cramMD5Digest(password, challengeHex)
	require.NoError(t, err)
	assert.Equal(t, "CRAM-MD5-"+expected, pwd)
}

// TestEarlyCRAMChallengeStillWorks is the regression pin: peers
// that emit OPT CRAM-MD5-* BEFORE M_ADR (the conventional shape)
// must continue to work. The post-M_ADR peek expires quickly
// without consuming anything; auth uses the early-captured
// challenge.
func TestEarlyCRAMChallengeStillWorks(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	const challengeHex = "abcdef0123456789"
	const password = "early-secret"

	pwdCh := make(chan string, 1)
	go func() {
		pwdCh <- runScriptedServerHandshake(t, serverConn,
			[]*Frame{CmdNUL("OPT", "CRAM-MD5-"+challengeHex)}, // before M_ADR
			nil, // nothing after
		)
	}()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		SessionPassword:  password,
		PostADRPeek:      200 * time.Millisecond,
	}
	client := NewSession(clientConn, clientCfg)
	require.NoError(t, client.HandshakeClient())

	pwd := <-pwdCh
	expected, _ := cramMD5Digest(password, challengeHex)
	assert.Equal(t, "CRAM-MD5-"+expected, pwd,
		"early CRAM challenge must still work (regression pin)")
}

// TestPostADRPeekTimesOutCleanly: server sends no post-M_ADR
// frames. The peek deadline expires and the client proceeds.
// The total time must be bounded by PostADRPeek + handshake
// margin (no hang).
func TestPostADRPeekTimesOutCleanly(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	pwdCh := make(chan string, 1)
	go func() {
		pwdCh <- runScriptedServerHandshake(t, serverConn, nil, nil)
	}()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		PostADRPeek:      150 * time.Millisecond,
	}
	client := NewSession(clientConn, clientCfg)

	start := time.Now()
	require.NoError(t, client.HandshakeClient())
	elapsed := time.Since(start)

	pwd := <-pwdCh
	assert.Equal(t, "-", pwd, "no password configured → wire sentinel '-'")
	assert.Less(t, elapsed, 1*time.Second,
		"peek deadline must bound the handshake; elapsed=%s", elapsed)
}

// TestPostADRPeekZeroDisablesPeek pins the legacy/test mode: with
// PostADRPeek=0 the client returns from receiveServerHandshake
// immediately on M_ADR, even if the server emits NULs after.
// (Those NULs end up consumed by later read paths or just sit in
// the kernel buffer for the duration of the test — the client
// doesn't peek for them.)
func TestPostADRPeekZeroDisablesPeek(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	pwdCh := make(chan string, 1)
	go func() {
		// Send a CRAM challenge after M_ADR — but with peek disabled,
		// the client won't see it before computing M_PWD.
		pwdCh <- runScriptedServerHandshake(t, serverConn, nil, []*Frame{
			CmdNUL("OPT", "CRAM-MD5-deadbeef"),
		})
	}()

	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		SessionPassword:  "secret",
		PostADRPeek:      0, // disabled
	}
	client := NewSession(clientConn, clientCfg)
	require.NoError(t, client.HandshakeClient())

	pwd := <-pwdCh
	assert.Equal(t, "secret", pwd,
		"with peek disabled, client falls back to plaintext (proves the peek is what enables late capture)")
}

// --- f100: client-preamble-first handshake (jNode compat) ---

// drainClientPreambleThenWrite is a scripted server that simulates a
// jNode-style peer: it does NOT write any frames until it has read
// the client's full preamble (M_NUL block plus M_ADR). Then it writes
// `serverPreamble`, reads the client's M_PWD, and writes M_OK.
// Returns the client's M_PWD payload via pwdCh.
//
// Using loopbackPair (TCP) is load-bearing: net.Pipe is synchronous
// and unbuffered, so the client's batch of M_NUL writes could block
// the moment the server starts writing back, deadlocking the test
// for reasons unrelated to the bug.
func drainClientPreambleThenWrite(t *testing.T, conn net.Conn, serverPreamble []*Frame, pwdCh chan<- string) {
	t.Helper()

	// Read frames until we've seen the client's M_ADR.
	for i := 0; i < 30; i++ {
		frame, err := ReadFrame(conn)
		if err != nil {
			t.Errorf("read client preamble: %v", err)
			pwdCh <- ""
			return
		}
		if !frame.Command {
			continue
		}
		if frame.Type == M_ADR {
			break
		}
	}

	// Now write our preamble.
	for _, f := range serverPreamble {
		if err := WriteFrame(conn, f); err != nil {
			t.Errorf("write server preamble: %v", err)
			pwdCh <- ""
			return
		}
	}

	// Read client M_PWD.
	deadline := time.Now().Add(5 * time.Second)
	_ = conn.SetReadDeadline(deadline)
	for i := 0; i < 20; i++ {
		frame, err := ReadFrame(conn)
		if err != nil {
			t.Errorf("read client M_PWD: %v", err)
			pwdCh <- ""
			return
		}
		if frame.Command && frame.Type == M_PWD {
			pwdCh <- string(frame.Data)
			_ = WriteFrame(conn, NewCommandFrame(M_OK, []byte("welcome")))
			return
		}
	}
	t.Errorf("never received M_PWD from client")
	pwdCh <- ""
}

// TestHandshakeClientSendsBeforeReadingServerPreamble is the
// load-bearing regression test for f100. Before the fix, the client
// called receiveServerHandshake first and would deadlock against a
// server that withholds its preamble until it sees client data. After
// the fix, the client sends its M_NULs + M_ADR first, which unblocks
// the server, which then writes its own preamble, and the handshake
// completes.
//
// We don't assert a specific timing budget — the round-trip on
// loopback is sub-millisecond and the handshake deadline is 5s, but
// the meaningful assertion is that HandshakeClient returns success
// at all (under the old code path, it would have returned an
// i/o-timeout error after HandshakeTimeout).
func TestHandshakeClientSendsBeforeReadingServerPreamble(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	serverPreamble := []*Frame{
		CmdNUL("SYS", "WaitForClientServer"),
		CmdNUL("ZYZ", "Tester"),
		CmdNUL("LOC", "Elsewhere"),
		CmdNUL("VER", "binkp/1.1"),
		CmdNUL("TIME", "Tue, 19 May 2026 12:00:00 +0000"),
		CmdADR("999:2/100@fidonet"),
	}

	pwdCh := make(chan string, 1)
	go drainClientPreambleThenWrite(t, serverConn, serverPreamble, pwdCh)

	client := NewSession(clientConn, SessionConfig{
		Addresses:        []string{"999:2/100.55@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
	})
	require.NoError(t, client.HandshakeClient(),
		"client must complete handshake against a server that withholds its preamble until it sees client data")

	// No CRAM challenge offered; M_PWD is the plaintext "-" sentinel.
	pwd := <-pwdCh
	assert.Equal(t, "-", pwd, "no SessionPassword + no CRAM challenge → wire sentinel '-'")
}

// TestHandshakeClientCRAMStillComputedAfterReorder confirms that the
// reorder does not break the early-CRAM case: server emits the
// challenge BEFORE its M_ADR (the conventional binkd / jNode shape).
// Client must still compute the correct CRAM-MD5 digest after
// receiveServerHandshake captures the challenge inline.
func TestHandshakeClientCRAMStillComputedAfterReorder(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	const challengeHex = "0123456789abcdef0123456789abcdef"
	const password = "shared-after-reorder"

	serverPreamble := []*Frame{
		CmdNUL("SYS", "PreCRAMServer"),
		CmdNUL("OPT", "CRAM-MD5-"+challengeHex),
		CmdNUL("VER", "binkp/1.1"),
		CmdADR("999:2/100@fidonet"),
	}

	pwdCh := make(chan string, 1)
	go drainClientPreambleThenWrite(t, serverConn, serverPreamble, pwdCh)

	client := NewSession(clientConn, SessionConfig{
		Addresses:        []string{"999:2/100.55@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		SessionPassword:  password,
	})
	require.NoError(t, client.HandshakeClient())

	expected, err := cramMD5Digest(password, challengeHex)
	require.NoError(t, err)
	pwd := <-pwdCh
	assert.Equal(t, "CRAM-MD5-"+expected, pwd,
		"early CRAM challenge must still produce the correct digest after the handshake reorder")
}

// TestHandshakeClientLateCRAMAfterReorder confirms the reorder
// doesn't regress PHASE6 commit 3's late-CRAM peek: server emits
// OPT CRAM-MD5-<hex> AFTER its M_ADR (Argus-style). The
// post-M_ADR peek inside receiveServerHandshake still captures
// the challenge before HandshakeClient computes M_PWD.
func TestHandshakeClientLateCRAMAfterReorder(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	const challengeHex = "fedcba9876543210fedcba9876543210"
	const password = "late-cram-after-reorder"

	// Note OPT comes AFTER M_ADR. The post-M_ADR peek (PostADRPeek
	// default 200ms) is what captures it.
	serverPreamble := []*Frame{
		CmdNUL("SYS", "PostADRCRAMServer"),
		CmdNUL("VER", "binkp/1.1"),
		CmdADR("999:2/100@fidonet"),
		CmdNUL("OPT", "CRAM-MD5-"+challengeHex),
	}

	pwdCh := make(chan string, 1)
	go drainClientPreambleThenWrite(t, serverConn, serverPreamble, pwdCh)

	client := NewSession(clientConn, SessionConfig{
		Addresses:        []string{"999:2/100.55@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		SessionPassword:  password,
		PostADRPeek:      300 * time.Millisecond,
	})
	require.NoError(t, client.HandshakeClient())

	expected, err := cramMD5Digest(password, challengeHex)
	require.NoError(t, err)
	pwd := <-pwdCh
	assert.Equal(t, "CRAM-MD5-"+expected, pwd,
		"late CRAM challenge (post-M_ADR peek) must still produce the correct digest after the handshake reorder")
}

// --- binkp/1.1 §3 outbound batch restart ---

// TestParseBinkpVersionFromVER: a VER value carrying a binkp/1.1
// suffix flips SupportsBatchRestart on.
func TestParseBinkpVersionFromVER(t *testing.T) {
	s := NewSession(nil, SessionConfig{})
	s.parseNUL("VER", "SomeMailer/3.0 binkp/1.1")
	assert.True(t, s.SupportsBatchRestart())
}

// TestParseBinkpVersionDefaultsTo10: a session that never saw a VER
// M_NUL defaults to binkp/1.0 (binkp11-en.txt §1 fallback).
func TestParseBinkpVersionDefaultsTo10(t *testing.T) {
	s := NewSession(nil, SessionConfig{})
	assert.False(t, s.SupportsBatchRestart(),
		"a session that never saw a VER must default to binkp/1.0")
}

// TestParseBinkpVersionMalformed: a VER value with no binkp/X.Y
// suffix falls back to 1.0 rather than mis-parsing.
func TestParseBinkpVersionMalformed(t *testing.T) {
	s := NewSession(nil, SessionConfig{})
	s.parseNUL("VER", "SomeMailer/3.0")
	assert.False(t, s.SupportsBatchRestart(),
		"a VER value without a binkp/X.Y suffix must fall back to 1.0")
}

// TestHandshakeVERBetweenPWDAndOK pins the M2 fix: a VER M_NUL that
// arrives between our M_PWD and the server's M_OK must still be
// parsed. With the old `case M_NUL: continue` in awaitHandshakeResult
// the late VER was dropped and the peer was misclassified as 1.0.
func TestHandshakeVERBetweenPWDAndOK(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	fixErr := runFixture(func() error {
		// Read the client preamble until M_ADR.
		for i := 0; i < 30; i++ {
			f, err := ReadFrame(serverConn)
			if err != nil {
				return err
			}
			if f.Command && f.Type == M_ADR {
				break
			}
		}
		// Server preamble WITHOUT a VER frame (peer looks like 1.0…).
		for _, fr := range []*Frame{
			CmdNUL("SYS", "LateVERServer"),
			CmdADR("999:2/100@fidonet"),
		} {
			if err := WriteFrame(serverConn, fr); err != nil {
				return err
			}
		}
		// Read the client's M_PWD.
		for i := 0; i < 20; i++ {
			f, err := ReadFrame(serverConn)
			if err != nil {
				return err
			}
			if f.Command && f.Type == M_PWD {
				break
			}
		}
		// …VER binkp/1.1 arrives AFTER M_PWD, BEFORE M_OK.
		if err := WriteFrame(serverConn, CmdNUL("VER", "fake binkp/1.1")); err != nil {
			return err
		}
		return WriteFrame(serverConn, CmdOK())
	})

	client := NewSession(clientConn, SessionConfig{
		Addresses:        []string{"999:2/100.55@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
	})
	require.NoError(t, client.HandshakeClient())
	require.NoError(t, <-fixErr)
	assert.True(t, client.SupportsBatchRestart(),
		"a VER binkp/1.1 M_NUL arriving between M_PWD and M_OK must be parsed")
}

// runFixture runs fn (a scripted peer) in a goroutine and returns a
// channel carrying its final error.
func runFixture(fn func() error) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- fn() }()
	return ch
}

// fxClientConfig is the standard client config for the batch-restart
// fixtures: a short PostEOBTimeout keeps the idle-drain waits fast.
func fxClientConfig() SessionConfig {
	return SessionConfig{
		Addresses:        []string{"999:2/100.55@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		PostEOBTimeout:   200 * time.Millisecond,
	}
}

// fakeHandshake plays the server side of a binkp handshake against a
// client's HandshakeClient. verFrames is the M_NUL VER preamble — the
// caller advertises binkp/1.1, binkp/1.0, or omits it entirely.
// Returns after writing M_OK; the caller then runs its transfer
// script on conn directly.
func fakeHandshake(conn net.Conn, verFrames []*Frame) error {
	for i := 0; i < 30; i++ {
		f, err := ReadFrame(conn)
		if err != nil {
			return fmt.Errorf("read client preamble: %w", err)
		}
		if f.Command && f.Type == M_ADR {
			break
		}
	}
	preamble := []*Frame{
		CmdNUL("SYS", "FakePeer"),
		CmdNUL("ZYZ", "Fake Sysop"),
		CmdNUL("LOC", "Fakeville"),
	}
	preamble = append(preamble, verFrames...)
	preamble = append(preamble, CmdADR("999:2/100@fidonet"))
	for _, fr := range preamble {
		if err := WriteFrame(conn, fr); err != nil {
			return fmt.Errorf("write server preamble: %w", err)
		}
	}
	for i := 0; i < 20; i++ {
		f, err := ReadFrame(conn)
		if err != nil {
			return fmt.Errorf("read client M_PWD: %w", err)
		}
		if f.Command && f.Type == M_PWD {
			break
		}
	}
	return WriteFrame(conn, CmdOK())
}

// fxReadCommand reads frames from conn until a command frame arrives.
func fxReadCommand(conn net.Conn) (*Frame, error) {
	for {
		f, err := ReadFrame(conn)
		if err != nil {
			return nil, err
		}
		if f.Command {
			return f, nil
		}
	}
}

// fxExpectCommand reads the next command frame and checks its type.
func fxExpectCommand(conn net.Conn, want uint8) error {
	f, err := fxReadCommand(conn)
	if err != nil {
		return err
	}
	if f.Type != want {
		return fmt.Errorf("expected %s, got %s", FrameTypeName(want), FrameTypeName(f.Type))
	}
	return nil
}

// fxAwaitReplyAck reads command frames until the client's M_GOT for a reply file
// arrives, IGNORING the client's restart M_EOBs along the way. This is what makes
// a hand-rolled restart peer compatible with BOTH the legacy half-duplex engine
// and the full-duplex engine. The duplex engine emits its restart
// M_EOB eagerly and interleaves its receive of the reply with its own EOB, so the
// reply can land in batch 1 OR batch 2 — the client sends EITHER two or three
// M_EOBs total, in either order relative to the reply's M_GOT. A peer therefore
// cannot script a fixed EOB count/order. It doesn't need to: once ONE dual-EOB
// exchange has completed (the caller sent its first peer M_EOB → everExchanged on
// the client) the peer only needs the reply's M_GOT, then it may hang up — the
// duplex engine resolves the half-open courtesy restart to a clean return via the
// everExchanged contract (exactly as legacy's drainPostEOB idle-window does). A 4s
// deadline guards against a hang; it is cleared on return.
func fxAwaitReplyAck(conn net.Conn) error {
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	for {
		f, err := fxReadCommand(conn)
		if err != nil {
			return fmt.Errorf("awaiting reply M_GOT: %w", err)
		}
		if f.Type == M_GOT {
			return nil
		}
		// Anything else (the client's eager restart M_EOB[s], a late M_NUL) is
		// ignored — we hang up as soon as the reply is ACKed.
	}
}

// fxReadIncomingFile reads an M_FILE header then drains DATA frames
// until the declared size is met. Returns the filename and payload.
func fxReadIncomingFile(conn net.Conn) (string, []byte, int64, error) {
	hdr, err := fxReadCommand(conn)
	if err != nil {
		return "", nil, 0, err
	}
	if hdr.Type != M_FILE {
		return "", nil, 0, fmt.Errorf("expected M_FILE, got %s", FrameTypeName(hdr.Type))
	}
	name, size, mtime, _, err := ParseFILE(hdr.Data)
	if err != nil {
		return "", nil, 0, err
	}
	var buf []byte
	for int64(len(buf)) < size {
		f, err := ReadFrame(conn)
		if err != nil {
			return "", nil, 0, err
		}
		if !f.Command {
			buf = append(buf, f.Data...)
		}
	}
	// Return the announced mtime so the fixture's M_GOT can echo it — a
	// compliant peer (binkd among them) matches the ACK on
	// name+size+time, which the session now enforces.
	return name, buf, mtime, nil
}

// fxWriteFile writes an M_FILE header plus the payload as one DATA frame.
func fxWriteFile(conn net.Conn, name string, data []byte) error {
	if err := WriteFrame(conn, CmdFILE(name, int64(len(data)), 1700000000, 0)); err != nil {
		return err
	}
	return WriteFrame(conn, NewDataFrame(data))
}

// TestExchangeFilesBatchRestartHappyPath: a binkp/1.1 peer ACKs our
// file, exchanges M_EOB, then streams a same-session reply file and
// exchanges M_EOB again — the §3 restart. The client must receive the
// reply file in the SAME ExchangeFiles call.
func TestExchangeFilesBatchRestartHappyPath(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientFile := FileToSend{Name: "out.pkt", Data: []byte("client outbound payload")}
	replyData := []byte("same-session AreaFix reply bytes")

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		name, data, mtime, err := fxReadIncomingFile(serverConn)
		if err != nil {
			return err
		}
		if name != clientFile.Name || string(data) != string(clientFile.Data) {
			return fmt.Errorf("unexpected client file %q (%q)", name, data)
		}
		if err := WriteFrame(serverConn, CmdGOT(name, int64(len(data)), mtime)); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #1 — completes exchange 1
			return err
		}
		if err := fxWriteFile(serverConn, "reply.pkt", replyData); err != nil { // same-session reply
			return err
		}
		// Order/count-tolerant: wait for the client's M_GOT(reply), ignoring its
		// eager restart M_EOB(s), then hang up — the duplex engine resolves the
		// half-open restart to a clean return (everExchanged). See fxAwaitReplyAck.
		if err := fxAwaitReplyAck(serverConn); err != nil {
			return err
		}
		return serverConn.Close()
	})

	client := NewSession(clientConn, fxClientConfig())
	require.NoError(t, client.HandshakeClient())
	require.True(t, client.SupportsBatchRestart(), "fixture advertised binkp/1.1")

	received, delivered, _, err := client.ExchangeFiles([]FileToSend{clientFile})
	require.NoError(t, err)
	require.NoError(t, <-fixErr)
	assert.Equal(t, 1, delivered)
	require.Len(t, received, 1)
	assert.Equal(t, "reply.pkt", received[0].Name)
	assert.Equal(t, replyData, received[0].Data)
}

// TestExchangeFilesEagerEOB: the peer sends its M_EOB BEFORE ACKing
// our file (jnode-style). The eager M_EOB is consumed inside
// sendFileWithReceive; the drain must not hang waiting for a "next"
// M_EOB that already arrived.
func TestExchangeFilesEagerEOB(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientFile := FileToSend{Name: "out.pkt", Data: []byte("eager-eob client payload")}
	replyData := []byte("eager-eob reply payload")

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #1, eager
			return err
		}
		name, data, mtime, err := fxReadIncomingFile(serverConn)
		if err != nil {
			return err
		}
		if err := WriteFrame(serverConn, CmdGOT(name, int64(len(data)), mtime)); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB — completes exchange 1
			return err
		}
		if err := fxWriteFile(serverConn, "reply.pkt", replyData); err != nil {
			return err
		}
		// Order/count-tolerant: await the reply's M_GOT (ignoring eager restart
		// M_EOBs), then hang up — the duplex engine resolves the half-open restart
		// to a clean return. See fxAwaitReplyAck.
		if err := fxAwaitReplyAck(serverConn); err != nil {
			return err
		}
		return serverConn.Close()
	})

	client := NewSession(clientConn, fxClientConfig())
	require.NoError(t, client.HandshakeClient())

	received, delivered, _, err := client.ExchangeFiles([]FileToSend{clientFile})
	require.NoError(t, err)
	require.NoError(t, <-fixErr)
	assert.Equal(t, 1, delivered)
	require.Len(t, received, 1)
	assert.Equal(t, replyData, received[0].Data)
}

// TestExchangeFilesPeerStallsOnRestart: the peer completes one full
// dual-EOB exchange (delivering a same-session reply) then stalls
// without performing the formal empty second exchange. Per the
// everExchanged design this is a CLEAN termination — the transfer's
// real work finished in batch 1.
func TestExchangeFilesPeerStallsOnRestart(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientFile := FileToSend{Name: "out.pkt", Data: []byte("stall-test client payload")}
	replyData := []byte("stall-test reply payload")

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		name, data, mtime, err := fxReadIncomingFile(serverConn)
		if err != nil {
			return err
		}
		if err := WriteFrame(serverConn, CmdGOT(name, int64(len(data)), mtime)); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #1 — completes exchange 1
			return err
		}
		if err := fxWriteFile(serverConn, "reply.pkt", replyData); err != nil {
			return err
		}
		// Await the reply's M_GOT (order/count-tolerant; ignores the client's eager
		// restart M_EOBs), then STALL — do NOT send a further M_EOB, do NOT close.
		// The client must resolve the half-open courtesy restart cleanly on its idle
		// timer (the everExchanged contract), not hang.
		if err := fxAwaitReplyAck(serverConn); err != nil {
			return err
		}
		return nil
	})

	client := NewSession(clientConn, fxClientConfig())
	require.NoError(t, client.HandshakeClient())

	start := time.Now()
	received, delivered, _, err := client.ExchangeFiles([]FileToSend{clientFile})
	elapsed := time.Since(start)

	require.NoError(t, err, "a peer stalling on the courtesy restart must not fail the transfer")
	require.NoError(t, <-fixErr)
	assert.Equal(t, 1, delivered)
	require.Len(t, received, 1)
	assert.Equal(t, replyData, received[0].Data)
	assert.Less(t, elapsed, 2*time.Second, "must terminate on the idle timer, not hang")
}

// TestExchangeFilesPeerNeverEOBs: the genuine failure mode — the peer
// ACKs our file but never sends ANY M_EOB. everExchanged never
// becomes true, so ExchangeFiles must return an error (with the
// partial-success delivered count preserved).
func TestExchangeFilesPeerNeverEOBs(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientFile := FileToSend{Name: "out.pkt", Data: []byte("no-eob client payload")}

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		name, data, mtime, err := fxReadIncomingFile(serverConn)
		if err != nil {
			return err
		}
		if err := WriteFrame(serverConn, CmdGOT(name, int64(len(data)), mtime)); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		// Never send M_EOB, never close.
		return nil
	})

	// A short transfer timeout keeps this brisk under BOTH engines: legacy trips
	// its 200ms PostEOBTimeout drain, but the duplex first batch (no exchange yet)
	// waits the full TransferTimeout for the peer's M_EOB, so cap it at 1s.
	cfg := fxClientConfig()
	cfg.TransferTimeout = 1 * time.Second
	client := NewSession(clientConn, cfg)
	require.NoError(t, client.HandshakeClient())

	received, delivered, _, err := client.ExchangeFiles([]FileToSend{clientFile})
	require.NoError(t, <-fixErr)
	require.Error(t, err, "a peer that never EOBs must surface an error")
	assert.Contains(t, err.Error(), "M_EOB")
	assert.Equal(t, 1, delivered, "the delivered prefix count survives the error")
	assert.Empty(t, received)
}

// TestExchangeFilesEmptyExchangeEndsCleanly: an empty poll (no
// outbound files) against a binkp/1.1 peer that does a single EOB
// exchange and closes — must terminate cleanly with no spurious
// restart.
func TestExchangeFilesEmptyExchangeEndsCleanly(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB
			return err
		}
		return serverConn.Close()
	})

	client := NewSession(clientConn, fxClientConfig())
	require.NoError(t, client.HandshakeClient())

	received, delivered, _, err := client.ExchangeFiles(nil)
	require.NoError(t, err)
	require.NoError(t, <-fixErr)
	assert.Equal(t, 0, delivered)
	assert.Empty(t, received)
}

// TestExchangeFilesBinkp10NoRestart: a binkp/1.0 peer must terminate
// on the first EOB exchange — the client must NOT send a restart
// M_EOB.
func TestExchangeFilesBinkp10NoRestart(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientFile := FileToSend{Name: "out.pkt", Data: []byte("binkp10 client payload")}

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.0")}); err != nil {
			return err
		}
		name, data, mtime, err := fxReadIncomingFile(serverConn)
		if err != nil {
			return err
		}
		if err := WriteFrame(serverConn, CmdGOT(name, int64(len(data)), mtime)); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #1
			return err
		}
		// A 1.0 peer must see NO restart M_EOB from us.
		_ = serverConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		if f, err := ReadFrame(serverConn); err == nil {
			return fmt.Errorf("1.0 peer must not receive a restart frame, got %s", FrameTypeName(f.Type))
		}
		return serverConn.Close()
	})

	client := NewSession(clientConn, fxClientConfig())
	require.NoError(t, client.HandshakeClient())
	require.False(t, client.SupportsBatchRestart(), "fixture advertised binkp/1.0")

	received, delivered, _, err := client.ExchangeFiles([]FileToSend{clientFile})
	require.NoError(t, err)
	require.NoError(t, <-fixErr)
	assert.Equal(t, 1, delivered)
	assert.Empty(t, received)
}

// TestExchangeFilesUnknownVersionTreatsAs10: a peer that sends no VER
// M_NUL at all is treated as binkp/1.0 — same no-restart behaviour as
// the explicit-1.0 case.
func TestExchangeFilesUnknownVersionTreatsAs10(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientFile := FileToSend{Name: "out.pkt", Data: []byte("unknown-version client payload")}

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, nil); err != nil { // no VER frame
			return err
		}
		name, data, mtime, err := fxReadIncomingFile(serverConn)
		if err != nil {
			return err
		}
		if err := WriteFrame(serverConn, CmdGOT(name, int64(len(data)), mtime)); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #1
			return err
		}
		_ = serverConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		if f, err := ReadFrame(serverConn); err == nil {
			return fmt.Errorf("unknown-version peer must not receive a restart frame, got %s", FrameTypeName(f.Type))
		}
		return serverConn.Close()
	})

	client := NewSession(clientConn, fxClientConfig())
	require.NoError(t, client.HandshakeClient())
	require.False(t, client.SupportsBatchRestart(), "fixture sent no VER")

	received, delivered, _, err := client.ExchangeFiles([]FileToSend{clientFile})
	require.NoError(t, err)
	require.NoError(t, <-fixErr)
	assert.Equal(t, 1, delivered)
	assert.Empty(t, received)
}

// TestExchangeFilesReceiveOnlyBatchRestarts pins M1: an empty poll
// where the binkp/1.1 peer offers exactly one file (M_FILE + M_EOB,
// two command frames) must still restart. Receiving a file is real
// traffic per binkp11-en.txt §3 — the binkd <=2 frame budget must not
// mistake it for an empty final exchange. The peer waits for our
// restart M_EOB; if we terminate early it hangs.
func TestExchangeFilesReceiveOnlyBatchRestarts(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	fileData := []byte("boss-offered file on an empty poll")

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := fxWriteFile(serverConn, "boss.pkt", fileData); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_GOT); err != nil { // our M_GOT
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
	require.NoError(t, client.HandshakeClient())

	received, delivered, _, err := client.ExchangeFiles(nil)
	require.NoError(t, err)
	require.NoError(t, <-fixErr)
	assert.Equal(t, 0, delivered)
	require.Len(t, received, 1)
	assert.Equal(t, "boss.pkt", received[0].Name)
	assert.Equal(t, fileData, received[0].Data)
}

// TestExchangeFilesErrorAfterExchangeIsClean pins M2: an M_ERR that
// arrives AFTER a full dual-EOB exchange (during the courtesy
// restart) must NOT surface as a transfer error — our file was
// already ACKed. The everExchanged contract resolves it to a clean
// return, exactly like a post-exchange EOF.
func TestExchangeFilesErrorAfterExchangeIsClean(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	clientFile := FileToSend{Name: "out.pkt", Data: []byte("acked-then-peer-errors payload")}

	fixErr := runFixture(func() error {
		if err := fakeHandshake(serverConn, []*Frame{CmdNUL("VER", "fake binkp/1.1")}); err != nil {
			return err
		}
		name, data, mtime, err := fxReadIncomingFile(serverConn)
		if err != nil {
			return err
		}
		if err := WriteFrame(serverConn, CmdGOT(name, int64(len(data)), mtime)); err != nil {
			return err
		}
		if err := fxExpectCommand(serverConn, M_EOB); err != nil { // our M_EOB
			return err
		}
		if err := WriteFrame(serverConn, CmdEOB()); err != nil { // peer M_EOB #1 — full exchange
			return err
		}
		if err := WriteFrame(serverConn, NewCommandFrame(M_ERR, []byte("peer abort during restart"))); err != nil {
			return err
		}
		return serverConn.Close()
	})

	client := NewSession(clientConn, fxClientConfig())
	require.NoError(t, client.HandshakeClient())

	received, delivered, _, err := client.ExchangeFiles([]FileToSend{clientFile})
	require.NoError(t, err, "an M_ERR after a completed exchange must not fail the transfer")
	require.NoError(t, <-fixErr)
	assert.Equal(t, 1, delivered)
	assert.Empty(t, received)
}

// TestSendOurInfoSkipsCRAMWhenSkipCRAMChallenge pins that the
// diagnostic knob gates the OPT CRAM-MD5-* emission: with a non-empty
// Passwords map the unconditional code path would advertise CRAM, but
// SkipCRAMChallenge=true must suppress it.
func TestSendOurInfoSkipsCRAMWhenSkipCRAMChallenge(t *testing.T) {
	config := SessionConfig{
		Addresses:         []string{"999:1/469@fidonet"},
		SystemName:        "TestBBS",
		HandshakeTimeout:  5 * time.Second,
		Passwords:         map[string]string{"999:1/1042@fidonet": "secret"},
		SkipCRAMChallenge: true,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	type framesResult struct {
		frames []*Frame
		err    error
	}
	resultCh := make(chan framesResult, 1)
	go func() {
		var frames []*Frame
		for i := 0; i < 20; i++ {
			f, err := ReadFrame(clientConn)
			if err != nil {
				resultCh <- framesResult{frames, err}
				return
			}
			frames = append(frames, f)
			if f.Command && f.Type == M_ADR {
				break
			}
		}
		resultCh <- framesResult{frames, nil}
	}()

	require.NoError(t, session.sendOurInfo())

	res := <-resultCh
	require.NoError(t, res.err)

	for _, f := range res.frames {
		if !f.Command || f.Type != M_NUL {
			continue
		}
		key, value := ParseNUL(f.Data)
		if strings.EqualFold(key, "OPT") {
			t.Fatalf("SkipCRAMChallenge=true must suppress OPT advertisement, got OPT %q", value)
		}
	}
	assert.Empty(t, session.cramChallenge,
		"no CRAM challenge should be generated when SkipCRAMChallenge=true")
}

// TestHandshakeSkipCRAMAcceptsPlaintextMPWD walks the full diagnostic
// path: the server has SkipCRAMChallenge=true plus a password for the
// client's AKA, the client (with no challenge to hash against) falls
// back to plaintext via computePasswordResponse, and the server's
// plaintext-compare branch accepts. Models TestClientServerLoopback
// CRAMMD5 byte-for-byte except for the knob.
func TestHandshakeSkipCRAMAcceptsPlaintextMPWD(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	const password = "shared-secret"

	serverCfg := SessionConfig{
		Addresses:         []string{"999:1/469@fidonet"},
		SystemName:        "Server",
		HandshakeTimeout:  5 * time.Second,
		TransferTimeout:   5 * time.Second,
		Passwords:         map[string]string{"999:1/1042@fidonet": password},
		SkipCRAMChallenge: true,
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		SessionPassword:  password,
	}

	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	payload := []byte("plaintext path bytes")
	files := []FileToSend{{Name: "00000001.pkt", Data: payload}}

	clientErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientErr <- err
			return
		}
		if _, err := client.SendFiles(files); err != nil {
			clientErr <- err
			return
		}
		clientErr <- nil
	}()

	require.NoError(t, server.Handshake())
	received, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-clientErr)

	require.Len(t, received, 1)
	assert.Equal(t, payload, received[0].Data)

	assert.Empty(t, server.cramChallenge,
		"SkipCRAMChallenge=true must prevent challenge generation")
	assert.False(t, strings.HasPrefix(strings.ToUpper(server.remoteInfo.Password), "CRAM-MD5-"),
		"client should have sent plaintext M_PWD, got %q", server.remoteInfo.Password)
	assert.Equal(t, password, server.remoteInfo.Password,
		"server must accept the plaintext M_PWD that matches the stored secret")
}

// TestDeclinedOfferSkipTakesGotArguments pins the M_SKIP an AcceptFile
// decline sends: M_GOT's three arguments ("name size time", FTS-1026), not
// the four of the M_FILE it answers. The duplex engine echoed M_FILE's
// argument, offset included; jNode 1.0.1 matches "name size time", took
// "name size time 0" for a file it never sent, and waited for an answer
// until it dropped the session (test zone, 2026-10-15).
func TestDeclinedOfferSkipTakesGotArguments(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	client := NewSession(clientConn, SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  3 * time.Second,
		AcceptFile:       func(FileInfo) AcceptDecision { return AcceptRefuse },
	})

	reply := []byte("the robot's answer")
	answer := make(chan *Frame, 1)
	go func() {
		defer close(answer)
		_ = WriteFrame(serverConn, CmdNUL("SYS", "SameSessionReplyServer"))
		_ = WriteFrame(serverConn, CmdADR("999:1/469@fidonet"))
		for {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_PWD {
				break
			}
		}
		_ = WriteFrame(serverConn, CmdOK())
		var hdr *Frame
		for hdr == nil {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_FILE {
				hdr = frame
			}
		}
		name, size, mtime, _, _ := ParseFILE(hdr.Data)
		for got := int64(0); got < size; {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if !frame.Command {
				got += int64(len(frame.Data))
			}
		}
		_ = WriteFrame(serverConn, CmdGOT(name, size, mtime))
		// The answer, offered in the same session.
		_ = WriteFrame(serverConn, NewCommandFrame(M_FILE,
			[]byte(fmt.Sprintf("reply.pkt %d %d 0", len(reply), time.Unix(2, 0).Unix()))))
		_ = WriteFrame(serverConn, NewDataFrame(reply))
		_ = WriteFrame(serverConn, CmdEOB())
		// The client's own M_EOB may come before its answer to the offer:
		// read until the connection closes.
		for {
			frame, err := ReadFrame(serverConn)
			if err != nil {
				return
			}
			if frame.Command && (frame.Type == M_GOT || frame.Type == M_SKIP) &&
				strings.HasPrefix(string(frame.Data), "reply.pkt ") {
				answer <- frame
			}
			if frame.Command && frame.Type == M_EOB {
				_ = WriteFrame(serverConn, CmdEOB())
			}
		}
	}()

	require.NoError(t, client.HandshakeClient())
	delivered, err := client.SendFiles([]FileToSend{
		{Name: "request.pkt", Data: []byte("request"), Mtime: time.Unix(1, 0)},
	})
	require.NoError(t, err)
	require.Equal(t, 1, delivered)
	clientConn.Close()
	select {
	case f, ok := <-answer:
		require.True(t, ok, "the peer saw no answer to its offer")
		require.Equal(t, uint8(M_SKIP), f.Type, "AcceptRefuse declines with M_SKIP")
		require.Equal(t, fmt.Sprintf("reply.pkt %d 2", len(reply)), string(f.Data), "M_SKIP takes M_GOT's arguments")
	case <-time.After(10 * time.Second):
		t.Fatal("no answer to the peer's offer")
	}
}
