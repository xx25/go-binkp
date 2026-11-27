package binkp

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// Internet Rex 2.31 reads only the legacy \HH filename escape. Measured in
// the test zone: "a\x20long.txt" was stored as "a", a UTF-8 name's escapes
// became an empty name, and our M_GOT for its "my\20file.txt" matched
// nothing in its send list.
func TestPeerWireFormInternetRexUsesLegacyEscape(t *testing.T) {
	s := NewSession(nil, SessionConfig{})
	s.parseNUL("VER", "Internet Rex 2.31 Win32 (binkp/1.1)")
	require.True(t, s.internetRex)

	cases := []struct {
		frame *Frame
		want  string
	}{
		{CmdFILE("a long.txt", 10, 5, 0), `a\20long.txt 10 5 0`},
		{CmdGOT("my file.txt", 3333, 7), `my\20file.txt 3333 7`},
		{CmdSKIP("файл.txt", 99, 7), `\d1\84\d0\b0\d0\b9\d0\bb.txt 99 7`},
		{CmdGET(`back\slash`, 9, 7, 4), `back\5cslash 9 7 4`},
		{CmdFILE("plain.pkt", 10, 5, 0), `plain.pkt 10 5 0`},
	}
	for _, c := range cases {
		got := s.peerWireForm(c.frame)
		assert.Equal(t, c.want, string(got.Data))
		assert.Equal(t, c.frame.Type, got.Type)
		// Our own parser reads the legacy form back to the same name, so
		// Rex's echo of it still matches the file we sent.
		wantName, _, _, _ := ParseGOT(c.frame.Data)
		gotName, _, _, _ := ParseGOT(got.Data)
		assert.Equal(t, wantName, gotName)
	}

	// Frames that carry no filename are never touched.
	nul := CmdNUL("OPT", `x\x20y`)
	assert.Same(t, nul, s.peerWireForm(nul))
	data := NewDataFrame([]byte(`a\x20b c`))
	assert.Same(t, data, s.peerWireForm(data))
}

func TestPeerWireFormOtherPeersKeepFTS1026Escape(t *testing.T) {
	for _, ver := range []string{"binkd/1.1a-115/Linux binkp/1.1", "ExampleMail/817dd57 binkp/1.1", ""} {
		s := NewSession(nil, SessionConfig{})
		if ver != "" {
			s.parseNUL("VER", ver)
		}
		f := CmdFILE("a long.txt", 10, 5, 0)
		assert.Same(t, f, s.peerWireForm(f), ver)
		assert.Equal(t, `a\x20long.txt 10 5 0`, string(f.Data))
	}
}

// Answering Rex after a clean end: one more M_EOB (Rex waits for a third,
// empty batch after sending any file that is not a packet), then let Rex
// hang up first — it logs "remote dropped connection" when we do.
func TestCloseAnsweringInternetRexSendsEOBAndLetsItHangUp(t *testing.T) {
	ours, rex := net.Pipe()
	s := NewSession(ours, SessionConfig{Addresses: []string{"999:1/3.1@testzone"}})
	s.answerer, s.eobSent, s.eobRecv = true, true, true
	s.parseNUL("VER", "Internet Rex 2.31 Win32 (binkp/1.1)")

	got := make(chan *Frame, 1)
	go func() {
		f, err := ReadFrame(rex)
		if err == nil {
			got <- f
		}
		close(got)
		_ = rex.Close() // Rex hangs up once it has its M_EOB
	}()

	start := time.Now()
	_ = s.Close()
	f := <-got
	require.NotNil(t, f, "Close must send Rex one more M_EOB")
	assert.True(t, f.Command)
	assert.Equal(t, uint8(M_EOB), f.Type)
	assert.Less(t, time.Since(start), rexCloseGrace/2,
		"Close must end on Rex's own hang-up, not wait out the grace")
}

// Every other caller gets no extra frame, only the chance to hang up
// first: Close ends on the peer's own hang-up, not on the grace.
func TestCloseAnsweringOtherCallersSendsNothingMore(t *testing.T) {
	ours, peer := net.Pipe()
	s := NewSession(ours, SessionConfig{Addresses: []string{"999:1/469@fidonet"}})
	s.answerer, s.eobSent, s.eobRecv = true, true, true
	s.parseNUL("VER", "binkd/1.1a-115/Linux binkp/1.1")

	read := make(chan error, 1)
	go func() {
		_ = peer.SetReadDeadline(time.Now().Add(peerCloseGrace / 3))
		_, err := ReadFrame(peer)
		read <- err
		_ = peer.Close() // the caller hangs up
	}()
	start := time.Now()
	_ = s.Close()
	err := <-read
	var ne net.Error
	assert.True(t, errors.As(err, &ne) && ne.Timeout(), "no frame after the session's own M_EOBs, got %v", err)
	assert.Less(t, time.Since(start), peerCloseGrace*2/3, "Close must end on the peer's hang-up")
}

// A peer that never hangs up costs at most the grace.
func TestCloseAfterCleanEndWaitsAtMostTheGrace(t *testing.T) {
	ours, peer := net.Pipe()
	defer peer.Close()
	s := NewSession(ours, SessionConfig{Addresses: []string{"999:1/469@fidonet"}})
	s.eobSent, s.eobRecv = true, true

	start := time.Now()
	_ = s.Close()
	assert.GreaterOrEqual(t, time.Since(start), peerCloseGrace)
	assert.Less(t, time.Since(start), peerCloseGrace+time.Second)
}

// MBSE's mbcico counts every command frame of a batch, its own included,
// and sends "M_NUL TRF" in the first: TRF plus the two M_EOBs make it open
// batch 2 on an empty poll. We must answer that batch's M_EOB rather than
// hang up on it ("tty_read: error flag", rc=108, on every empty poll).
func TestEmptyPollAnswersMbcicoSecondBatch(t *testing.T) {
	serverConn, clientConn := loopbackPair(t)
	defer serverConn.Close()
	defer clientConn.Close()
	mbcico := NewSession(serverConn, f11Cfg("999:1/469@fidonet", "mbcico/1.0.8"))
	us := NewSession(clientConn, f11Cfg("999:1/1042@fidonet", "Client"))

	eobs := make(chan int, 1)
	go func() {
		if err := mbcico.Handshake(); err != nil {
			eobs <- -1
			return
		}
		_ = WriteFrame(serverConn, CmdNUL("TRF", "0 0"))
		_ = WriteFrame(serverConn, CmdEOB())
		_ = serverConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n := 0
		for n < 2 {
			f, err := ReadFrame(serverConn)
			if err != nil {
				break
			}
			if f.Command && f.Type == M_EOB {
				n++
				if n == 1 {
					_ = WriteFrame(serverConn, CmdEOB()) // "transmitter starts batch 2"
				}
			}
		}
		eobs <- n
		_ = serverConn.Close() // batch 2 had two frames: session complete
	}()

	require.NoError(t, us.HandshakeClient())
	_, _, _, err := us.ExchangeFiles(nil)
	require.NoError(t, err)
	_ = us.Close()
	assert.Equal(t, 2, <-eobs, "our M_EOB for batch 1 and for mbcico's batch 2")
}

// Calling another instance of our own mailer we hang up at once: it waits for us, and two
// waiting sides would each cost the other the whole grace.
func TestCallerClosesFirstOnOwnProductAnswerer(t *testing.T) {
	ours, peer := net.Pipe()
	defer peer.Close()
	s := NewSession(ours, SessionConfig{
		Addresses: []string{"999:1/1042@fidonet"},
		Version:   "ExampleMail/v0.1.9/freebsd-arm64 binkp/1.1",
	})
	s.eobSent, s.eobRecv = true, true
	s.parseNUL("VER", "ExampleMail/d5531ed/linux-amd64 binkp/1.1")

	start := time.Now()
	_ = s.Close()
	assert.Less(t, time.Since(start), peerCloseGrace/2)
}

func TestSameMailer(t *testing.T) {
	for _, c := range []struct {
		ours, theirs string
		want         bool
	}{
		{"ExampleMail/v1/linux-amd64 binkp/1.1", "ExampleMail/d5531ed/linux-arm64 binkp/1.1", true},
		{"ExampleMail/v1 binkp/1.1", "binkd/1.1a-113/Linux binkp/1.1", false},
		{"ExampleMail/v1 binkp/1.1", "examplemail/v1 binkp/1.1", false},
		{"binkp/1.1", "binkp/1.1", false}, // the default Version names no product
		{"", "", false},
		{"Mailer", "Mailer", false}, // no '/': not a product/version form
		{"/1.0", "/1.0", false},
	} {
		assert.Equal(t, c.want, sameMailer(c.ours, c.theirs), "%q vs %q", c.ours, c.theirs)
	}
}

// PeerClosesLast, when set, replaces the same-product default outright.
func TestPeerClosesLastOverridesTheDefault(t *testing.T) {
	ours, peer := net.Pipe()
	defer peer.Close()
	s := NewSession(ours, SessionConfig{
		Version:        "Mailer/1 binkp/1.1",
		PeerClosesLast: func(ver string) bool { return strings.HasPrefix(ver, "Waiter/") },
	})
	s.parseNUL("VER", "Mailer/2 binkp/1.1")
	assert.False(t, s.closeFirst(), "the same-product default no longer applies")
	s.parseNUL("VER", "Waiter/7 binkp/1.1")
	assert.True(t, s.closeFirst())
}
