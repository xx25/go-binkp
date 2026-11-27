package binkp

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stuckWriteConn is a connection whose peer has stopped reading: once
// stuck, a Write blocks until it is released or its write deadline
// passes — which it tracks itself, as a socket does.
type stuckWriteConn struct {
	net.Conn
	stuck   atomic.Bool
	release chan struct{}

	mu sync.Mutex
	wd time.Time
}

func newStuckWriteConn(c net.Conn) *stuckWriteConn {
	return &stuckWriteConn{Conn: c, release: make(chan struct{})}
}

func (c *stuckWriteConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.wd = t
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *stuckWriteConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wd = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *stuckWriteConn) Write(p []byte) (int, error) {
	for c.stuck.Load() {
		select {
		case <-c.release:
			c.stuck.Store(false)
		case <-time.After(10 * time.Millisecond):
			c.mu.Lock()
			wd := c.wd
			c.mu.Unlock()
			if !wd.IsZero() && time.Now().After(wd) {
				return 0, os.ErrDeadlineExceeded
			}
		}
	}
	return c.Conn.Write(p)
}

// handshakeOver is handshakeAsCaller with the server's side of the
// connection wrapped.
func handshakeOver(t *testing.T, cfg SessionConfig, wrap func(net.Conn) net.Conn) (*Session, net.Conn) {
	t.Helper()
	sc, pc := loopbackPair(t)
	srv := NewSession(wrap(sc), cfg)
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

func oneByteFile(i int) []byte {
	var b bytes.Buffer
	b.Write(cmdBytes(M_FILE, fmt.Sprintf("f%04d.bin 1 1700000000 0", i)))
	_ = WriteFrame(&b, NewDataFrame([]byte{'x'}))
	return b.Bytes()
}

// A peer that sends files and never reads our acknowledgements — which
// a strictly half-duplex sender does, legitimately, for its whole batch.
// Reading is NOT stopped for it: every file is taken while nothing we
// write goes out. The acknowledgements past the in-memory budget wait
// in a session file, and all of them go out, in order, once the peer
// reads.
func TestDuplexKeepsReadingWhileAcknowledgementsPileUp(t *testing.T) {
	const files = 3000 // well past dpxAckMemBytes of one-byte-file acks
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = 60 * time.Second
	cfg.ReceiveSpoolDir = t.TempDir()
	var conn *stuckWriteConn
	srv, pc := handshakeOver(t, cfg, func(c net.Conn) net.Conn {
		conn = newStuckWriteConn(c)
		return conn
	})
	var offered atomic.Int64
	srv.SetAcceptFile(func(FileInfo) AcceptDecision { offered.Add(1); return AcceptReceive })

	conn.stuck.Store(true) // from here nothing we write goes out
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		f, _, _, err := srv.ExchangeFiles(nil)
		done <- result{len(f), err}
	}()

	go func() {
		for i := 0; i < files; i++ {
			_, _ = pc.Write(oneByteFile(i))
		}
		_, _ = pc.Write(cmdBytes(M_EOB, ""))
	}()

	// Every file is taken with the writer blocked the whole time.
	require.Eventually(t, func() bool { return offered.Load() == files },
		20*time.Second, 10*time.Millisecond, "reading went on with the writer blocked")
	spilled := func() []string {
		m, err := filepath.Glob(filepath.Join(cfg.ReceiveSpoolDir, "recv-acks-*.tmp"))
		require.NoError(t, err)
		return m
	}
	require.Eventually(t, func() bool { return len(spilled()) == 1 },
		5*time.Second, 10*time.Millisecond, "the overflow waits in one session file")

	// The peer starts reading: everything is acknowledged, in order.
	close(conn.release)
	gots := 0
	_ = pc.SetReadDeadline(time.Now().Add(30 * time.Second))
	for gots < files {
		f, err := ReadFrame(pc)
		require.NoError(t, err, "after %d M_GOT", gots)
		if f.Command && f.Type == M_GOT {
			require.Equal(t, fmt.Sprintf("f%04d.bin", gots), strings.Fields(string(f.Data))[0])
			gots++
		}
	}
	_ = pc.Close()
	r := <-done
	require.NoError(t, r.err)
	assert.Equal(t, files, r.n)
	assert.Empty(t, spilled(), "the session file is removed with the session")
}

// The other end of the same case: the peer never does read. The files
// it sent are not published (their acknowledgements never went out),
// the session ends at the writer's deadline, and nothing is left in the
// spool — neither the session file nor the staged files behind it.
func TestDuplexBlockedWriterEndsTheSessionAndLeavesNothingBehind(t *testing.T) {
	const files = 3000
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = 2 * time.Second
	cfg.ReceiveSpoolDir = t.TempDir()
	var conn *stuckWriteConn
	srv, pc := handshakeOver(t, cfg, func(c net.Conn) net.Conn {
		conn = newStuckWriteConn(c)
		return conn
	})
	conn.stuck.Store(true)
	done := make(chan error, 1)
	var got []ReceivedFile
	go func() {
		var err error
		got, _, _, err = srv.ExchangeFiles(nil)
		done <- err
	}()
	go func() {
		for i := 0; i < files; i++ {
			if _, err := pc.Write(oneByteFile(i)); err != nil {
				return
			}
		}
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(cfg.TransferTimeout + terminalWriteTimeout + 20*time.Second):
		t.Fatal("the session outlived its write deadline")
	}
	assert.Empty(t, got, "nothing unacknowledged is published")
	left, err := os.ReadDir(cfg.ReceiveSpoolDir)
	require.NoError(t, err)
	assert.Empty(t, left, "no session file and no staged file is left behind")
}

// A peer that never reads but keeps sending — anything; M_NUL will do —
// used to keep our blocked write, and its session slot, alive for as
// long as it liked: every frame it sent re-armed the write deadline.
// The write deadline now moves only with the writer's own progress.
func TestDuplexChatterDoesNotKeepABlockedWriteAlive(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = time.Second
	var conn *stuckWriteConn
	srv, pc := handshakeOver(t, cfg, func(c net.Conn) net.Conn {
		conn = newStuckWriteConn(c)
		return conn
	})
	conn.stuck.Store(true)

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				if _, err := pc.Write(cmdBytes(M_NUL, "TIME still here")); err != nil {
					return
				}
			}
		}
	}()

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := srv.ExchangeFiles(nil)
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		// The write deadline, then the terminal frame's own short one
		// (it is tried, and blocks the same way).
		assert.Less(t, time.Since(start), cfg.TransferTimeout+terminalWriteTimeout+2*time.Second,
			"ended at the write deadline, chatter or not")
	case <-time.After(cfg.TransferTimeout + terminalWriteTimeout + 6*time.Second):
		t.Fatal("the session outlived its write deadline while the peer kept sending")
	}
}

// A session takes at most SetMaxInboundFiles offered files. Past it the
// session ends with M_BSY — "call again" — in both receive loops: what
// was acknowledged is delivered, the rest stays with the sender.
func TestASessionTakesOnlySoManyFiles(t *testing.T) {
	for name, run := range map[string]func(*Session) ([]ReceivedFile, error){
		"ReceiveFiles": func(s *Session) ([]ReceivedFile, error) { return s.ReceiveFiles() },
		"ExchangeFiles": func(s *Session) ([]ReceivedFile, error) {
			files, _, _, err := s.ExchangeFiles(nil)
			return files, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultSessionConfig()
			cfg.Addresses = []string{"999:1/2"}
			cfg.TransferTimeout = 10 * time.Second
			srv, pc := handshakeAsCaller(t, cfg)
			srv.SetMaxInboundFiles(3)

			done := make(chan error, 1)
			go func() { _, err := run(srv); _ = srv.Close(); done <- err }()

			go func() {
				for i := 0; i < 5; i++ {
					_, _ = pc.Write(oneByteFile(i))
				}
			}()

			var gots []string
			var last *Frame
			_ = pc.SetReadDeadline(time.Now().Add(8 * time.Second))
			for {
				f, err := ReadFrame(pc)
				if err != nil {
					break
				}
				if !f.Command {
					continue
				}
				if f.Type == M_GOT {
					gots = append(gots, strings.Fields(string(f.Data))[0])
				}
				if f.Type == M_BSY || f.Type == M_ERR {
					last = f
				}
			}
			require.ErrorIs(t, <-done, ErrTooManyFiles)
			require.NotNil(t, last, "the session ends with a frame, not a bare close")
			assert.Equal(t, uint8(M_BSY), last.Type, "try again — never M_ERR, which a caller may file as final")
			assert.Contains(t, string(last.Data), "too many files")
			assert.LessOrEqual(t, len(gots), 3)
			for _, g := range gots {
				assert.Contains(t, []string{"f0000.bin", "f0001.bin", "f0002.bin"}, g)
			}
		})
	}

	t.Run("no bound unless one is set", func(t *testing.T) {
		s := &Session{}
		for i := 0; i < 10000; i++ {
			require.NoError(t, s.countInboundOffer())
		}
		s.SetMaxInboundFiles(10001)
		require.NoError(t, s.countInboundOffer())
		assert.ErrorIs(t, s.countInboundOffer(), ErrTooManyFiles)
	})
}

// The other half of "the write deadline moves with the writer": a
// receive that lasts longer than the timeout, during which we write
// nothing, must not leave a write deadline in the past for the
// acknowledgement that ends it.
func TestDuplexAcknowledgesAfterAReceiveLongerThanTheTimeout(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = time.Second
	srv, pc := handshakeAsCaller(t, cfg)
	done := make(chan error, 1)
	go func() {
		_, _, _, err := srv.ExchangeFiles(nil)
		done <- err
	}()

	const chunks = 10
	_, _ = pc.Write(cmdBytes(M_FILE, fmt.Sprintf("slow.bin %d 1700000000 0", chunks)))
	for i := 0; i < chunks; i++ { // 3 s of receiving, three timeouts long
		time.Sleep(300 * time.Millisecond)
		var b bytes.Buffer
		_ = WriteFrame(&b, NewDataFrame([]byte{'x'}))
		_, err := pc.Write(b.Bytes())
		require.NoError(t, err)
	}
	_, _ = pc.Write(cmdBytes(M_EOB, ""))

	got := false
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !got {
		f, err := ReadFrame(pc)
		require.NoError(t, err, "the acknowledgement must arrive")
		if f.Command && f.Type == M_ERR {
			t.Fatalf("M_ERR: %s", f.Data)
		}
		got = f.Command && f.Type == M_GOT
	}
	_ = pc.Close()
	require.NoError(t, <-done)
}

// slowArmConn delays SetWriteDeadline, widening the window between a
// frame reaching the writer and the write deadline being set.
type slowArmConn struct{ net.Conn }

func (c slowArmConn) SetWriteDeadline(t time.Time) error {
	time.Sleep(100 * time.Millisecond)
	return c.Conn.SetWriteDeadline(t)
}

// The ORDER, pinned: the write deadline is set before the frame is
// offered to the writer, not after. Set after, the writer can be inside
// Write on the old deadline first — and the plain long-receive test
// above passes that shape almost every time. With the arm slowed down
// it cannot.
func TestDuplexArmsTheWriteDeadlineBeforeTheWriterHasTheFrame(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = time.Second
	srv, pc := handshakeOver(t, cfg, func(c net.Conn) net.Conn { return slowArmConn{c} })
	done := make(chan error, 1)
	go func() { _, _, _, err := srv.ExchangeFiles(nil); done <- err }()

	const chunks = 8
	_, _ = pc.Write(cmdBytes(M_FILE, fmt.Sprintf("slow.bin %d 1700000000 0", chunks)))
	for i := 0; i < chunks; i++ {
		time.Sleep(300 * time.Millisecond)
		var b bytes.Buffer
		_ = WriteFrame(&b, NewDataFrame([]byte{'x'}))
		_, err := pc.Write(b.Bytes())
		require.NoError(t, err)
	}
	_, _ = pc.Write(cmdBytes(M_EOB, ""))

	got := false
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for !got {
		f, err := ReadFrame(pc)
		require.NoError(t, err, "the acknowledgement must arrive")
		if f.Command && f.Type == M_ERR {
			t.Fatalf("M_ERR: %s", f.Data)
		}
		got = f.Command && f.Type == M_GOT
	}
	_ = pc.Close()
	require.NoError(t, <-done)
}
