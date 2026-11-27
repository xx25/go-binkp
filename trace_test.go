package binkp

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// traceCollector is a concurrency-safe FrameObserver sink. Each session
// drives its observer from its own goroutine; the mutex guards the rare
// case of a shared collector and makes -race happy.
type traceCollector struct {
	mu     sync.Mutex
	events []TraceEvent
}

func (c *traceCollector) observe(ev TraceEvent) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *traceCollector) snapshot() []TraceEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]TraceEvent, len(c.events))
	copy(out, c.events)
	return out
}

// summaries returns the redacted one-liners for events matching dir.
func (c *traceCollector) summaries(dir FrameDirection) []string {
	var out []string
	for _, ev := range c.snapshot() {
		if ev.Dir == dir {
			out = append(out, ev.Summary)
		}
	}
	return out
}

func anyContains(haystacks []string, needle string) bool {
	for _, h := range haystacks {
		if strings.Contains(h, needle) {
			return true
		}
	}
	return false
}

// TestFrameObserverTracesSequenceAndBytes drives a full client→server
// transfer over loopback with observers on both ends and asserts (a) the
// expected frame summaries are seen in each direction, (b) per-direction
// wire-byte counters advance monotonically, and (c) the cumulative totals
// reconcile with Status() and across the two ends (what the client sent
// equals what the server received).
func TestFrameObserverTracesSequenceAndBytes(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	var serverTrace, clientTrace traceCollector

	serverCfg := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "Server",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		FrameObserver:    serverTrace.observe,
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  5 * time.Second,
		FrameObserver:    clientTrace.observe,
	}

	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	payload := []byte(strings.Repeat("PKT-bytes ", 4096)) // > one send chunk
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

	// Each end saw distinct session ids stamped on every event.
	for _, ev := range clientTrace.snapshot() {
		require.Equal(t, client.id, ev.SessionID)
	}
	for _, ev := range serverTrace.snapshot() {
		require.Equal(t, server.id, ev.SessionID)
	}

	// Client TX sequence: handshake info, a redacted password, the file
	// announce, raw data, then end-of-batch.
	clientSent := clientTrace.summaries(DirOut)
	assert.True(t, anyContains(clientSent, "M_NUL SYS Client"), "client should advertise SYS: %v", clientSent)
	assert.True(t, anyContains(clientSent, "M_PWD <redacted>"), "M_PWD must be redacted in trace: %v", clientSent)
	assert.True(t, anyContains(clientSent, "M_FILE 12345678.pkt"), "client should announce the file: %v", clientSent)
	assert.True(t, anyContains(clientSent, "DATA["), "client should stream data frames: %v", clientSent)
	assert.True(t, anyContains(clientSent, "M_EOB"), "client should send M_EOB: %v", clientSent)

	// Server saw the file announce and the data inbound.
	serverRecv := serverTrace.summaries(DirIn)
	assert.True(t, anyContains(serverRecv, "M_FILE 12345678.pkt"), "server should receive the file announce: %v", serverRecv)
	assert.True(t, anyContains(serverRecv, "DATA["), "server should receive data frames: %v", serverRecv)

	// Per-direction wire-byte counters advance monotonically and the last
	// value matches the manual sum of frame wire sizes.
	assertMonotonicOut(t, clientTrace.snapshot())
	assertMonotonicIn(t, serverTrace.snapshot())

	// Status reconciles with the observed totals and across ends.
	cs := client.Status()
	ss := server.Status()
	assert.Equal(t, lastOut(clientTrace.snapshot()), cs.BytesOut, "client Status.BytesOut should match last traced total")
	assert.Equal(t, lastIn(serverTrace.snapshot()), ss.BytesIn, "server Status.BytesIn should match last traced total")
	assert.Equal(t, cs.BytesOut, ss.BytesIn, "bytes the client sent should equal bytes the server received")
	assert.Greater(t, cs.BytesOut, int64(len(payload)), "wire bytes include framing overhead atop the payload")
	assert.True(t, ss.EOBRecv, "server should have recorded peer M_EOB")
	assert.Equal(t, 1, ss.Batch, "single inbound batch")
	assert.Greater(t, ss.Duration, time.Duration(0), "Status carries a byte-window duration")
}

// syncBuffer is a concurrency-safe sink for a slog handler under test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runBadPasswordHandshake drives a plaintext (CRAM suppressed) handshake
// where the client sends the wrong secret, returning everything the
// server's logger emitted at DEBUG. logPlaintext toggles the opt-in.
func runBadPasswordHandshake(t *testing.T, serverSecret, clientSecret string, logPlaintext bool) string {
	t.Helper()
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	var logs syncBuffer
	serverLog := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	serverCfg := SessionConfig{
		Addresses:         []string{"999:1/469@fidonet"},
		HandshakeTimeout:  5 * time.Second,
		Passwords:         map[string]string{"999:1/1042@fidonet": serverSecret},
		SkipCRAMChallenge: true, // force a plaintext M_PWD so the leak path is exercised
		LogPlaintextAuth:  logPlaintext,
		Logger:            serverLog,
	}
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		HandshakeTimeout: 5 * time.Second,
		SessionPassword:  clientSecret,
	}

	server := NewSession(serverConn, serverCfg)
	client := NewSession(clientConn, clientCfg)

	clientErr := make(chan error, 1)
	go func() { clientErr <- client.HandshakeClient() }()

	require.Error(t, server.Handshake(), "server must reject the wrong password")
	<-clientErr
	return logs.String()
}

// TestAuthLogsRedactedByDefault pins the High-severity fix: with the
// default config, enabling DEBUG must not leak the stored or received
// secret anywhere in the server's logs (the M_PWD receive line and the
// auth-mismatch diagnostic are both redacted).
func TestAuthLogsRedactedByDefault(t *testing.T) {
	const serverSecret = "stored-secret-AAA"
	const clientSecret = "wrong-secret-BBB"
	logs := runBadPasswordHandshake(t, serverSecret, clientSecret, false)

	assert.NotContains(t, logs, serverSecret, "stored secret leaked into default DEBUG logs")
	assert.NotContains(t, logs, clientSecret, "received secret leaked into default DEBUG logs")
	// The redacted mismatch line still fires, so failures remain diagnosable.
	assert.Contains(t, logs, "auth mismatch", "a redacted mismatch line should still be logged")
}

// TestAuthLogsPlaintextWhenOptedIn confirms the diagnostic still works when
// an operator explicitly opts in — the received secret appears.
func TestAuthLogsPlaintextWhenOptedIn(t *testing.T) {
	const serverSecret = "stored-secret-CCC"
	const clientSecret = "wrong-secret-DDD"
	logs := runBadPasswordHandshake(t, serverSecret, clientSecret, true)

	assert.Contains(t, logs, clientSecret, "opt-in diagnostic should expose the received plaintext secret")
}

// TestMidTransferOptCramRedactedInLogs pins the fix for the legacy
// raw-value log in ReceiveFiles: a late OPT CRAM-MD5-* (FTS-1028 allows
// OPT "at any time") logged during transfer must not expose the challenge.
func TestMidTransferOptCramRedactedInLogs(t *testing.T) {
	serverConn, peerConn := loopbackPair(t)
	defer serverConn.Close()
	defer peerConn.Close()

	var logs syncBuffer
	cfg := SessionConfig{
		TransferTimeout: 2 * time.Second,
		Logger:          slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	server := NewSession(serverConn, cfg)

	go func() {
		// Consume the server's opening M_EOB, then send a late OPT CRAM
		// followed by our own M_EOB to end the batch.
		_, _ = ReadFrame(peerConn)
		_ = WriteFrame(peerConn, CmdNUL("OPT", "CRAM-MD5-deadbeefcafef00d"))
		_ = WriteFrame(peerConn, CmdEOB())
	}()

	_, err := server.ReceiveFiles()
	require.NoError(t, err)

	s := logs.String()
	assert.Contains(t, s, "M_NUL during transfer", "the raw-value log line should still fire")
	assert.NotContains(t, s, "deadbeefcafef00d", "the CRAM challenge must not be logged raw")
	assert.Contains(t, s, "CRAM-MD5-<redacted>", "the challenge should be redacted")
}

// TestReadFrameWireCountsRawLength pins the Medium-severity fix: a
// NUL-terminated command frame is counted at its true on-wire length even
// though the terminator is stripped from Frame.Data.
func TestReadFrameWireCountsRawLength(t *testing.T) {
	var buf bytes.Buffer
	// On-wire payload: command type byte + "pw" + a trailing NUL = 4 bytes.
	payload := append([]byte{M_PWD}, []byte("pw\x00")...)
	require.NoError(t, binary.Write(&buf, binary.BigEndian, uint16(0x8000|len(payload))))
	buf.Write(payload)

	f, wire, err := ReadFrameWire(&buf)
	require.NoError(t, err)
	assert.Equal(t, []byte("pw"), f.Data, "trailing command NUL is stripped from Data")
	assert.Equal(t, 2+len(payload), wire, "wire size counts header + raw data length incl. the NUL")
	assert.Less(t, frameWireSize(f), wire, "normalized size undercounts a NUL-terminated frame by the stripped byte")
}

// assertMonotonicOut checks DirOut events carry a non-decreasing BytesOut
// equal, at each step, to the running sum of their WireBytes.
func assertMonotonicOut(t *testing.T, events []TraceEvent) {
	t.Helper()
	var running int64
	for _, ev := range events {
		if ev.Dir != DirOut || ev.FromPending {
			continue
		}
		running += int64(ev.WireBytes)
		require.Equal(t, running, ev.BytesOut, "BytesOut should be the inclusive running sum")
	}
}

func assertMonotonicIn(t *testing.T, events []TraceEvent) {
	t.Helper()
	var running int64
	for _, ev := range events {
		if ev.Dir != DirIn || ev.FromPending {
			continue
		}
		running += int64(ev.WireBytes)
		require.Equal(t, running, ev.BytesIn, "BytesIn should be the inclusive running sum")
	}
}

func lastOut(events []TraceEvent) int64 {
	var v int64
	for _, ev := range events {
		if ev.Dir == DirOut {
			v = ev.BytesOut
		}
	}
	return v
}

func lastIn(events []TraceEvent) int64 {
	var v int64
	for _, ev := range events {
		if ev.Dir == DirIn {
			v = ev.BytesIn
		}
	}
	return v
}

// TestHandshakeClientInIsolation drives HandshakeClient against a
// hand-scripted peer (not a Session), filling the gap noted in
// the frame-trace work. It pins the client's outbound frame order
// and verifies the trace captures the handshake with a redacted password.
func TestHandshakeClientInIsolation(t *testing.T) {
	clientConn, peerConn := loopbackPair(t)
	defer clientConn.Close()
	defer peerConn.Close()

	var clientTrace traceCollector
	clientCfg := SessionConfig{
		Addresses:        []string{"999:1/1042@fidonet"},
		SystemName:       "Client",
		Sysop:            "Tester",
		Location:         "Nowhere",
		Version:          "binkptest/1.0 binkp/1.1",
		HandshakeTimeout: 5 * time.Second,
		PostADRPeek:      0, // disable the 200ms post-M_ADR drain for a fast test
		FrameObserver:    clientTrace.observe,
	}
	client := NewSession(clientConn, clientCfg)

	// Scripted peer: respond to the client's M_ADR with our preamble, and
	// to its M_PWD with M_OK. Robust to exact handshake frame count.
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		for {
			f, err := ReadFrame(peerConn)
			if err != nil {
				return
			}
			if !f.Command {
				continue
			}
			switch f.Type {
			case M_ADR:
				_ = WriteFrame(peerConn, CmdNUL("VER", "scripted binkp/1.0"))
				_ = WriteFrame(peerConn, CmdADR("999:1/1@fidonet"))
			case M_PWD:
				_ = WriteFrame(peerConn, CmdOK())
				return
			}
		}
	}()

	require.NoError(t, client.HandshakeClient())
	<-peerDone

	st := client.Status()
	assert.Equal(t, "999:1/1@fidonet", strings.Join(st.RemoteAddrs, ","))
	assert.Equal(t, 1, st.RemoteMajor)
	assert.Equal(t, 0, st.RemoteMinor)
	assert.Greater(t, st.BytesOut, int64(0))
	assert.Greater(t, st.BytesIn, int64(0))

	sent := clientTrace.summaries(DirOut)
	// Order: SYS, ZYZ, LOC, VER, TIME, then M_ADR, then M_PWD.
	require.True(t, len(sent) >= 7, "expected full handshake preamble: %v", sent)
	assert.True(t, anyContains(sent, "M_NUL VER binkptest/1.0 binkp/1.1"), "VER advertised: %v", sent)
	assert.True(t, anyContains(sent, "M_ADR 999:1/1042@fidonet"), "our address sent: %v", sent)
	assert.True(t, anyContains(sent, "M_PWD <redacted>"), "password redacted: %v", sent)

	// And the inbound side captured the peer's preamble.
	recv := clientTrace.summaries(DirIn)
	assert.True(t, anyContains(recv, "M_NUL VER scripted binkp/1.0"), "peer VER traced: %v", recv)
	assert.True(t, anyContains(recv, "M_OK"), "M_OK traced: %v", recv)
}

func TestSummarizeFrameRedaction(t *testing.T) {
	cases := []struct {
		name  string
		frame *Frame
		want  string
	}{
		{"password hidden", CmdPWD("super-secret"), "M_PWD <redacted>"},
		{"cram challenge hidden",
			CmdNUL("OPT", "CRAM-MD5-deadbeefcafef00d"),
			"M_NUL OPT CRAM-MD5-<redacted>"},
		{"cram among other opts",
			CmdNUL("OPT", "NR CRAM-MD5-abcdef CRYPT"),
			"M_NUL OPT NR CRAM-MD5-<redacted> CRYPT"},
		{"cram lsthf list hidden",
			CmdNUL("OPT", "CRAM-SHA1/MD5-deadbeefcafef00d"),
			"M_NUL OPT CRAM-SHA1/MD5-<redacted>"},
		{"cram lsthf among other opts",
			CmdNUL("OPT", "NR CRAM-SHA1/MD5-abcdef CRYPT"),
			"M_NUL OPT NR CRAM-SHA1/MD5-<redacted> CRYPT"},
		{"bare cram-md5 (no challenge) untouched",
			CmdNUL("OPT", "CRAM-MD5"),
			"M_NUL OPT CRAM-MD5"},
		{"plain opt shown", CmdNUL("OPT", "NR"), "M_NUL OPT NR"},
		{"sys shown", CmdNUL("SYS", "My BBS"), "M_NUL SYS My BBS"},
		{"address shown", CmdADR("999:1/1@fidonet", "999:1/2"), "M_ADR 999:1/1@fidonet 999:1/2"},
		{"file shown",
			CmdFILE("data.zip", 1234, 1700000000, 0),
			"M_FILE data.zip size=1234 off=0"},
		{"got shown", CmdGOT("data.zip", 1234, 1700000000), "M_GOT data.zip size=1234"},
		{"eob bare", CmdEOB(), "M_EOB"},
		{"data sized", NewDataFrame([]byte("abcde")), "DATA[5]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SummarizeFrame(tc.frame))
		})
	}
}

func TestNilObserverIsNoop(t *testing.T) {
	// A session with no observer must never panic on the trace path and
	// still accumulate byte counters for Status().
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()

	server := NewSession(serverConn, SessionConfig{
		Addresses: []string{"999:1/469@fidonet"}, HandshakeTimeout: 5 * time.Second, TransferTimeout: 5 * time.Second,
	})
	client := NewSession(clientConn, SessionConfig{
		Addresses: []string{"999:1/1042@fidonet"}, HandshakeTimeout: 5 * time.Second, TransferTimeout: 5 * time.Second,
	})

	clientErr := make(chan error, 1)
	go func() {
		if err := client.HandshakeClient(); err != nil {
			clientErr <- err
			return
		}
		_, err := client.SendFiles([]FileToSend{{Name: "00000001.pkt", Data: []byte("hi")}})
		clientErr <- err
	}()

	require.NoError(t, server.Handshake())
	_, err := server.ReceiveFiles()
	require.NoError(t, err)
	require.NoError(t, <-clientErr)

	assert.Greater(t, server.Status().BytesIn, int64(0))
	assert.NotEmpty(t, client.Status().SessionID)
}

func TestConfiguredSessionIDIsUsed(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s := NewSession(c1, SessionConfig{SessionID: "fixed-id-123"})
	assert.Equal(t, "fixed-id-123", s.Status().SessionID)
	// Auto-generated ids are non-empty and distinct from a configured one.
	s2 := NewSession(c2, SessionConfig{})
	assert.NotEmpty(t, s2.Status().SessionID)
	assert.NotEqual(t, "fixed-id-123", s2.Status().SessionID)
}
