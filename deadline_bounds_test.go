package binkp

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

func cmdBytes(typ uint8, arg string) []byte {
	var b bytes.Buffer
	_ = WriteFrame(&b, NewCommandFrame(typ, []byte(arg)))
	return b.Bytes()
}

// handshakeAsCaller plays a minimal password-less caller against a
// server-side Session and returns once M_OK has arrived.
func handshakeAsCaller(t *testing.T, cfg SessionConfig) (*Session, net.Conn) {
	t.Helper()
	sc, pc := loopbackPair(t)
	srv := NewSession(sc, cfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	readUntil := func(typ uint8) {
		for {
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			f, err := ReadFrame(pc)
			require.NoError(t, err)
			if f.Command && f.Type == typ {
				return
			}
		}
	}
	readUntil(M_ADR)
	_, _ = pc.Write(cmdBytes(M_ADR, "999:1/1"))
	_, _ = pc.Write(cmdBytes(M_PWD, "-"))
	readUntil(M_OK)
	require.NoError(t, <-errc)
	_ = pc.SetReadDeadline(time.Time{})
	return srv, pc
}

// A file that arrives later than HandshakeTimeout after connect is still
// acknowledged: the receive loop gives each frame it writes its own
// write deadline, where it used to inherit the handshake's absolute one
// and fail the M_GOT.
func TestReceiveFilesAcksAFileThatArrivesAfterTheHandshakeDeadline(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.HandshakeTimeout = 400 * time.Millisecond
	cfg.TransferTimeout = 10 * time.Second
	srv, pc := handshakeAsCaller(t, cfg)

	type result struct {
		files []ReceivedFile
		err   error
	}
	done := make(chan result, 1)
	go func() { f, e := srv.ReceiveFiles(); done <- result{f, e} }()

	time.Sleep(900 * time.Millisecond) // well past the handshake deadline
	_, _ = pc.Write(cmdBytes(M_FILE, "late.bin 4 1700000000 0"))
	var data bytes.Buffer
	_ = WriteFrame(&data, NewDataFrame([]byte("abcd")))
	_, _ = pc.Write(data.Bytes())

	gotACK := false
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !gotACK {
		f, err := ReadFrame(pc)
		if err != nil {
			break
		}
		gotACK = f.Command && f.Type == M_GOT
	}
	_, _ = pc.Write(cmdBytes(M_EOB, ""))
	_ = pc.Close()
	r := <-done
	assert.True(t, gotACK, "M_GOT must reach the sender (ReceiveFiles: %v)", r.err)
	require.Len(t, r.files, 1)
	assert.Equal(t, "late.bin", r.files[0].Name)
}

// The post-M_ADR peek is bounded: an answerer that keeps sending M_NUL
// cannot hold a dial past the peek's own end.
func TestPostADRPeekEndsDespiteAStreamOfNULs(t *testing.T) {
	sc, pc := loopbackPair(t)
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.PostADRPeek = 50 * time.Millisecond
	cfg.HandshakeTimeout = 30 * time.Second
	cl := NewSession(pc, cfg)

	done := make(chan error, 1)
	go func() { done <- cl.HandshakeClient() }()
	go func() { // swallow what the dialer sends
		buf := make([]byte, 4096)
		for {
			if _, err := sc.Read(buf); err != nil {
				return
			}
		}
	}()
	_, _ = sc.Write(cmdBytes(M_ADR, "999:1/1"))
	stop := make(chan struct{})
	go func() { // an M_NUL every 10 ms, forever
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				if _, err := sc.Write(cmdBytes(M_NUL, "TIME x")); err != nil {
					return
				}
			}
		}
	}()

	// The peek must end by itself. What the handshake does next with an
	// answerer that never stops is its own business (it gives up on the
	// frame budget of the M_OK wait); the point is that it RETURNS,
	// where the unbounded peek never did.
	defer close(stop)
	select {
	case <-done:
	case <-time.After(postADRPeekFloor + 5*time.Second):
		t.Fatal("HandshakeClient is still blocked: the post-M_ADR peek never ended")
	}
}

type writeDeadlineRecorder struct {
	net.Conn
	mu sync.Mutex
	wd []time.Duration
}

func (c *writeDeadlineRecorder) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wd = append(c.wd, time.Until(t))
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}
func (c *writeDeadlineRecorder) snapshot() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.wd...)
}

// ReceiveFiles gives its own frames a TransferTimeout write deadline, and
// only its own: a terminal frame written afterwards sets a SHORT deadline
// on purpose (a peer that stops reading must not pin the session), and
// that deadline has to survive.
func TestCloseKeepsItsShortWriteDeadlineAfterReceiveFiles(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = 120 * time.Second
	sc, pc := loopbackPair(t)
	rec := &writeDeadlineRecorder{Conn: sc}
	srv := NewSession(rec, cfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	readUntil := func(typ uint8) {
		for {
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			f, err := ReadFrame(pc)
			require.NoError(t, err)
			if f.Command && f.Type == typ {
				return
			}
		}
	}
	readUntil(M_ADR)
	_, _ = pc.Write(cmdBytes(M_ADR, "999:1/1"))
	_, _ = pc.Write(cmdBytes(M_PWD, "-"))
	readUntil(M_OK)
	require.NoError(t, <-errc)

	done := make(chan error, 1)
	go func() { _, e := srv.ReceiveFiles(); done <- e }()
	_, _ = pc.Write(cmdBytes(M_EOB, ""))
	require.NoError(t, <-done)
	assert.False(t, srv.armWriteDeadline, "the flag is scoped to ReceiveFiles")

	srv.internetRex = true // the Close path that writes one more M_EOB after the terminal deadline
	before := len(rec.snapshot())
	go func() { // let Rex "hang up first"
		time.Sleep(100 * time.Millisecond)
		_ = pc.Close()
	}()
	require.NoError(t, srv.Close())
	ds := rec.snapshot()[before:]
	require.NotEmpty(t, ds)
	require.LessOrEqual(t, ds[len(ds)-1], terminalWriteTimeout+time.Second,
		"the last write deadline before Close's terminal frame must stay at terminalWriteTimeout")
}

// With frames arriving slower than the frame budget can be spent, it is
// the peek's TIME bound that ends it — and it ends between frames, so
// the M_PWD that follows goes out on an intact stream.
func TestPostADRPeekTimeBound(t *testing.T) {
	sc, pc := loopbackPair(t)
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.PostADRPeek = 300 * time.Millisecond
	cfg.HandshakeTimeout = 30 * time.Second
	cl := NewSession(pc, cfg)
	done := make(chan error, 1)
	go func() { done <- cl.HandshakeClient() }()

	_, _ = sc.Write(cmdBytes(M_ADR, "999:1/1"))
	stop := make(chan struct{})
	defer close(stop)
	go func() { // one M_NUL every 200 ms: ~12 frames by the 2.4 s end, under the 32-frame budget
		for {
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
				if _, err := sc.Write(cmdBytes(M_NUL, "TIME x")); err != nil {
					return
				}
			}
		}
	}()

	start := time.Now()
	sawPWD := false
	_ = sc.SetReadDeadline(time.Now().Add(10 * time.Second))
	for !sawPWD {
		f, err := ReadFrame(sc)
		require.NoError(t, err, "the dialer's frames must stay well-formed")
		sawPWD = f.Command && f.Type == M_PWD
	}
	elapsed := time.Since(start)
	want := max(postADRPeekRounds*cfg.PostADRPeek, postADRPeekFloor)
	assert.GreaterOrEqual(t, elapsed, want-200*time.Millisecond, "the peek ran to its time bound")
	assert.Less(t, elapsed, want+2*time.Second, "and ended there")
	_, _ = sc.Write(cmdBytes(M_OK, "non-secure"))
	require.NoError(t, <-done)
}
