package binkp

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// commandsUntilClose reads everything the peer sends until it closes
// and returns EVERY frame, data frames included, in order.
func commandsUntilClose(t *testing.T, c net.Conn) []*Frame {
	t.Helper()
	var out []*Frame
	_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
	for {
		f, err := ReadFrame(c)
		if err != nil {
			require.True(t, errors.Is(err, io.EOF), "the session must end in a clean close, got %v", err)
			return out
		}
		out = append(out, f)
	}
}

// lastFrame returns the one terminal frame of the stream, having
// checked that it is the only M_ERR / M_BSY and that nothing — no
// M_EOB, no data — follows it.
func lastFrame(t *testing.T, fs []*Frame) *Frame {
	t.Helper()
	require.NotEmpty(t, fs)
	terminals := 0
	for _, f := range fs {
		if f.Command && (f.Type == M_ERR || f.Type == M_BSY) {
			terminals++
		}
	}
	last := fs[len(fs)-1]
	require.Equal(t, 1, terminals, "exactly one terminal frame")
	require.True(t, last.Command && (last.Type == M_ERR || last.Type == M_BSY),
		"the terminal frame is the last thing sent, got %s after it", FrameTypeName(last.Type))
	return last
}

// A handshake we give up on ends with ONE terminal frame and nothing
// behind it — never a bare close, never an M_EOB after the M_ERR.
func TestAnswererHandshakeAlwaysEndsWithATerminalFrame(t *testing.T) {
	base := func() SessionConfig {
		cfg := DefaultSessionConfig()
		cfg.Addresses = []string{"999:1/2"}
		cfg.HandshakeTimeout = 3 * time.Second
		return cfg
	}
	run := func(t *testing.T, cfg SessionConfig, peer func(net.Conn)) (*Frame, error) {
		t.Helper()
		sc, pc := loopbackPair(t)
		defer pc.Close()
		srv := NewSession(sc, cfg)
		errc := make(chan error, 1)
		go func() {
			err := srv.Handshake()
			_ = srv.Close()
			errc <- err
		}()
		if peer != nil {
			peer(pc)
		}
		frames := commandsUntilClose(t, pc)
		return lastFrame(t, frames), <-errc
	}

	// A timeout is "try again", not a verdict: M_BSY. A caller that
	// reads M_ERR as final would fail its queued mail over a lost packet.
	t.Run("a silent caller gets M_BSY at the timeout", func(t *testing.T) {
		cfg := base()
		cfg.HandshakeTimeout = 300 * time.Millisecond
		last, err := run(t, cfg, nil)
		require.Error(t, err)
		assert.Equal(t, uint8(M_BSY), last.Type)
		assert.Equal(t, "handshake timeout", string(last.Data))
	})

	// FTS-1026 Table 2: an unexpected known frame is answered M_ERR.
	t.Run("a frame out of order gets M_ERR", func(t *testing.T) {
		last, err := run(t, base(), func(pc net.Conn) {
			_, _ = pc.Write(cmdBytes(M_EOB, ""))
		})
		require.Error(t, err)
		assert.Equal(t, uint8(M_ERR), last.Type)
		assert.Equal(t, "unexpected frame in handshake", string(last.Data))
	})

	// The password lookup outlives the handshake deadline, so the M_OK
	// write fails before a byte of it is sent. The stream is intact:
	// the caller is still told, and told "try later".
	t.Run("a write that never started does not silence the terminal frame", func(t *testing.T) {
		cfg := base()
		cfg.HandshakeTimeout = 400 * time.Millisecond
		cfg.ResolvePasswordErr = func(string) (string, bool, error) {
			time.Sleep(700 * time.Millisecond)
			return "", false, nil
		}
		last, err := run(t, cfg, func(pc net.Conn) {
			_, _ = pc.Write(cmdBytes(M_ADR, "999:1/1"))
			_, _ = pc.Write(cmdBytes(M_PWD, "-"))
		})
		require.Error(t, err)
		assert.Equal(t, uint8(M_BSY), last.Type)
		assert.Equal(t, "handshake timeout", string(last.Data))
	})

	// Internet Rex gets a second M_EOB and a grace wait after a CLEAN
	// end. Neither may follow a terminal frame, even with its M_EOB in.
	t.Run("no clean-end courtesies behind a terminal frame", func(t *testing.T) {
		start := time.Now()
		last, err := run(t, base(), func(pc net.Conn) {
			_, _ = pc.Write(cmdBytes(M_NUL, "VER Internet Rex 2.31 Win32 (binkp/1.1)"))
			_, _ = pc.Write(cmdBytes(M_EOB, ""))
		})
		require.Error(t, err)
		assert.Equal(t, uint8(M_ERR), last.Type)
		assert.Less(t, time.Since(start), terminalDrain+time.Second, "the drain only — no clean-end grace on top")
	})

	t.Run("a caller that hangs up is sent nothing more", func(t *testing.T) {
		sc, pc := loopbackPair(t)
		defer pc.Close()
		srv := NewSession(sc, base())
		errc := make(chan error, 1)
		go func() {
			err := srv.Handshake()
			_ = srv.Close()
			errc <- err
		}()
		_ = pc.(*net.TCPConn).CloseWrite()
		for _, f := range commandsUntilClose(t, pc) {
			require.True(t, f.Command)
			assert.Contains(t, []uint8{M_NUL, M_ADR}, f.Type, "only our preamble, got %s", FrameTypeName(f.Type))
		}
		require.Error(t, <-errc)
	})

	t.Run("an oversized reason is clipped, not dropped", func(t *testing.T) {
		srv, pc := handshakeAsCaller(t, base())
		defer pc.Close()
		go func() { _ = srv.Reject(strings.Repeat("x", 40000)) }()
		last := lastFrame(t, commandsUntilClose(t, pc))
		assert.Equal(t, uint8(M_ERR), last.Type)
		assert.Len(t, last.Data, maxTerminalText)
	})

	t.Run("a credential verdict is the last frame, no M_EOB behind it", func(t *testing.T) {
		cfg := base()
		cfg.Passwords = map[string]string{"999:1/1": "right"}
		last, err := run(t, cfg, func(pc net.Conn) {
			_, _ = pc.Write(cmdBytes(M_ADR, "999:1/1"))
			_, _ = pc.Write(cmdBytes(M_PWD, "wrong"))
		})
		require.Error(t, err)
		assert.Equal(t, uint8(M_ERR), last.Type)
		assert.Contains(t, string(last.Data), "bad password")
	})

	t.Run("the peer's own M_ERR is not answered", func(t *testing.T) {
		sc, pc := loopbackPair(t)
		defer pc.Close()
		srv := NewSession(sc, base())
		errc := make(chan error, 1)
		go func() {
			err := srv.Handshake()
			_ = srv.Close()
			errc <- err
		}()
		_, _ = pc.Write(cmdBytes(M_ERR, "go away"))
		for _, f := range commandsUntilClose(t, pc) {
			require.True(t, f.Command)
			assert.Contains(t, []uint8{M_NUL, M_ADR}, f.Type, "only our preamble, got %s", FrameTypeName(f.Type))
		}
		require.Error(t, <-errc)
	})
}

// The calling side refuses to send a plaintext password where CRAM-MD5
// is required — and says so, instead of hanging up.
func TestCallerSaysWhyWhenCRAMIsRequiredAndMissing(t *testing.T) {
	sc, pc := loopbackPair(t)
	defer pc.Close()
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.HandshakeTimeout = 3 * time.Second
	cfg.SessionPassword = "secret"
	cfg.RequireCRAMMD5 = true
	cli := NewSession(sc, cfg)
	errc := make(chan error, 1)
	go func() {
		err := cli.HandshakeClient()
		_ = cli.Close()
		errc <- err
	}()
	_, _ = pc.Write(cmdBytes(M_ADR, "999:1/1")) // no OPT CRAM-MD5 offered
	frames := commandsUntilClose(t, pc)
	require.ErrorIs(t, <-errc, ErrCRAMMD5Required)
	last := lastFrame(t, frames)
	assert.Equal(t, uint8(M_ERR), last.Type)
	assert.Equal(t, "CRAM-MD5 is required", string(last.Data))
	for _, f := range frames {
		assert.NotEqual(t, uint8(M_PWD), f.Type, "no password response is sent")
	}
}

// Two instances of this mailer, the caller's M_PWD lost on the way: the
// answerer's timeout must reach the caller as "busy" — the dialer files
// "server rejected" under permanent failures and fails the queued mail.
func TestAnswererTimeoutIsNotARejectionToTheCaller(t *testing.T) {
	sc, pc := loopbackPair(t)
	defer pc.Close()
	acfg := DefaultSessionConfig()
	acfg.Addresses = []string{"999:1/2"}
	acfg.HandshakeTimeout = 400 * time.Millisecond
	srv := NewSession(sc, acfg)
	go func() { _ = srv.Handshake(); _ = srv.Close() }()

	// The caller's half by hand: preamble, then wait for the verdict
	// exactly as awaitHandshakeResult does.
	ccfg := DefaultSessionConfig()
	ccfg.Addresses = []string{"999:1/1"}
	ccfg.HandshakeTimeout = 5 * time.Second
	cli := NewSession(pc, ccfg)
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = pc.Write(cmdBytes(M_ADR, "999:1/1")) // and no M_PWD
	err := cli.awaitHandshakeResult()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "server busy")
	assert.NotContains(t, err.Error(), "server rejected")
}

// AbortWithFrame against a peer that is still sending: the frame is
// read by the peer, because the close waits for the half-close and a
// bounded drain instead of resetting a connection with unread input.
func TestAbortWithFrameReachesAPeerThatIsStillSending(t *testing.T) {
	for _, tc := range []struct {
		typ  uint8
		text string
	}{{M_ERR, "not for you"}, {M_BSY, "busy, try later"}} {
		cfg := DefaultSessionConfig()
		cfg.Addresses = []string{"999:1/2"}
		srv, pc := handshakeAsCaller(t, cfg)

		// The peer pushes data we never read, then looks for our verdict.
		var blob bytes.Buffer
		for i := 0; i < 16; i++ {
			_ = WriteFrame(&blob, NewDataFrame(make([]byte, 16000)))
		}
		wrote := make(chan struct{})
		go func() { _, _ = pc.Write(blob.Bytes()); close(wrote) }()

		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- srv.AbortWithFrame(tc.typ, tc.text) }()

		<-wrote
		frames := commandsUntilClose(t, pc)
		last := lastFrame(t, frames)
		assert.Equal(t, tc.typ, last.Type)
		assert.Equal(t, tc.text, string(last.Data))
		_ = pc.Close()
		<-done
		assert.Less(t, time.Since(start), terminalDrain+3*time.Second, "the drain is bounded")
	}
}

// The peer ends a transfer with M_BSY while our file is unacknowledged:
// nothing of ours follows its terminal frame — no M_EOB, no M_ERR.
func TestNothingIsSentAfterThePeersTerminalFrame(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = 5 * time.Second
	srv, pc := handshakeAsCaller(t, cfg)
	defer pc.Close()

	done := make(chan error, 1)
	go func() {
		_, _, _, err := srv.ExchangeFiles([]FileToSend{{Name: "a.pkt", Data: []byte("0123456789")}})
		_ = srv.Close()
		done <- err
	}()

	// Read up to our M_FILE, then end it.
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := ReadFrame(pc)
		require.NoError(t, err)
		if f.Command && f.Type == M_FILE {
			break
		}
	}
	_, _ = pc.Write(cmdBytes(M_BSY, "going down"))
	for _, f := range commandsUntilClose(t, pc) {
		assert.False(t, f.Command, "a %s followed the peer's M_BSY", FrameTypeName(f.Type))
	}
	require.Error(t, <-done)
}
