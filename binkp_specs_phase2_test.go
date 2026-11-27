package binkp

// Binkp specification conformance tests, part 2:
//   SHA1 CRAM (FTS-1027): select the strongest offered client-side,
//        validate either algorithm server-side. (We no longer ADVERTISE the
//        SHA1/MD5 list — see handshake.go.)
//   explicit M_ERR on local transfer failure before teardown, instead of
//        the deferred Close()'s misleading M_EOB.
//
// Advertising the "CRAM-SHA1/MD5-<hex>" list was safe against binkd (it
// finds "MD5" anywhere in the token) but not against binkit, jnode, qico,
// ginko or golden, which is why the offer went back to bare CRAM-MD5.

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSelectCRAMAlgHonorsOfferOrder pins the strongest-first selection: we
// take the FIRST algorithm in the offered list that we support, honoring the
// offerer's most-preferred-first order (FTS-1027 §1.6).
func TestSelectCRAMAlgHonorsOfferOrder(t *testing.T) {
	tests := []struct {
		list    string
		wantAlg string
		wantOK  bool
	}{
		{"SHA1/MD5", "SHA1", true}, // SHA1 offered first → SHA1
		{"MD5/SHA1", "MD5", true},  // MD5 offered first → MD5 (honor order)
		{"MD5", "MD5", true},       // bare binkd offer
		{"SHA1", "SHA1", true},
		{"SHA256/MD5", "MD5", true},   // skip the unsupported, take MD5
		{"SHA256/SHA1", "SHA1", true}, // skip the unsupported, take SHA1
		{"SHA256", "", false},         // nothing we support
		{"sha1/md5", "SHA1", true},    // case-insensitive
	}
	for _, tt := range tests {
		alg, ok := selectCRAMAlg(tt.list)
		assert.Equalf(t, tt.wantOK, ok, "ok for %q", tt.list)
		assert.Equalf(t, tt.wantAlg, alg, "alg for %q", tt.list)
	}
}

// TestExtractCRAMChallengeReturnsAlg pins that the captured algorithm rides
// out of extractCRAMChallenge alongside the challenge bytes.
func TestExtractCRAMChallengeReturnsAlg(t *testing.T) {
	ch := hex.EncodeToString([]byte("0123456789abcdef"))

	_, alg, ok := extractCRAMChallenge("CRAM-SHA1/MD5-" + ch)
	require.True(t, ok)
	assert.Equal(t, "SHA1", alg)

	_, alg, ok = extractCRAMChallenge("CRAM-MD5-" + ch)
	require.True(t, ok)
	assert.Equal(t, "MD5", alg)
}

// TestComputeResponseUsesSelectedAlg proves the client emits a CRAM-SHA1
// digest when it selected SHA1, and CRAM-MD5 when it selected MD5 — and that
// the two digests differ (the algorithm actually changed the HMAC).
func TestComputeResponseUsesSelectedAlg(t *testing.T) {
	challenge := []byte("sixteen-byte-chl")

	sha := &Session{config: SessionConfig{SessionPassword: "pw"}, cramChallenge: challenge, cramAlg: "SHA1"}
	md := &Session{config: SessionConfig{SessionPassword: "pw"}, cramChallenge: challenge, cramAlg: "MD5"}

	rSHA := sha.computePasswordResponse()
	rMD := md.computePasswordResponse()

	assert.True(t, strings.HasPrefix(rSHA, "CRAM-SHA1-"), "got %q", rSHA)
	assert.True(t, strings.HasPrefix(rMD, "CRAM-MD5-"), "got %q", rMD)
	assert.NotEqual(t, rSHA, rMD, "different algorithms must yield different digests")
}

// TestComputeResponseDefaultsToMD5 pins the safety net: an unset/garbage
// cramAlg falls back to MD5 (the FTS-1027 mandated minimum) rather than
// emitting an algorithm-less or plaintext response.
func TestComputeResponseDefaultsToMD5(t *testing.T) {
	for _, alg := range []string{"", "BOGUS"} {
		s := &Session{config: SessionConfig{SessionPassword: "pw"}, cramChallenge: []byte("chchchchchchchch"), cramAlg: alg}
		assert.Truef(t, strings.HasPrefix(s.computePasswordResponse(), "CRAM-MD5-"),
			"cramAlg %q must default to MD5", alg)
	}
}

// TestValidateCRAMAcceptsBothAlgorithms is the server-side pin: a digest
// computed with either algorithm validates against the matching secret and
// fails against a wrong one. This is the path that lets a SHA1-capable peer
// AND a binkd peer (CRAM-MD5) both authenticate against our challenge.
func TestValidateCRAMAcceptsBothAlgorithms(t *testing.T) {
	const secret = "shared-secret"
	challenge := []byte("0123456789abcdef")
	s := &Session{cramChallenge: challenge}

	for _, alg := range []string{"MD5", "SHA1"} {
		good := cramComputeDigest(alg, secret, challenge)
		assert.Truef(t, s.validateCRAM(secret, good), "%s: correct digest must validate", alg)
		assert.Falsef(t, s.validateCRAM("wrong-secret", good), "%s: wrong secret must fail", alg)
	}
}

// TestValidateCRAMRejectsUnsupportedAlg: a token naming an algorithm we do
// not implement must fail closed (never authenticate), even with a
// well-formed hex digest.
func TestValidateCRAMRejectsUnsupportedAlg(t *testing.T) {
	s := &Session{cramChallenge: []byte("0123456789abcdef")}
	bogus := "CRAM-SHA256-" + hex.EncodeToString([]byte("whatever-digest!"))
	assert.False(t, s.validateCRAM("secret", bogus))
}

// TestValidateCRAMRejectsWithoutChallenge: no challenge issued → no CRAM
// validation can succeed (defends the server-without-challenge case).
func TestValidateCRAMRejectsWithoutChallenge(t *testing.T) {
	s := &Session{} // no cramChallenge
	resp := cramComputeDigest("MD5", "secret", []byte("0123456789abcdef"))
	assert.False(t, s.validateCRAM("secret", resp))
}

// TestCRAMSelectThenValidateRoundTrip exercises the full client→server CRAM
// loop in isolation for both algorithms: capture the offer, select the alg,
// compute the response, and verify the server accepts it.
func TestCRAMSelectThenValidateRoundTrip(t *testing.T) {
	const secret = "round-trip-secret"
	challenge := []byte("fedcba9876543210")
	chHex := hex.EncodeToString(challenge)

	for _, offer := range []struct {
		opt     string
		wantAlg string
	}{
		{"CRAM-SHA1/MD5-" + chHex, "SHA1"}, // modern peer offer → SHA1
		{"CRAM-MD5-" + chHex, "MD5"},       // bare binkd offer → MD5
	} {
		gotCh, alg, ok := extractCRAMChallenge(offer.opt)
		require.Truef(t, ok, "offer %q", offer.opt)
		require.Equal(t, offer.wantAlg, alg)
		require.Equal(t, challenge, gotCh)

		client := &Session{config: SessionConfig{SessionPassword: secret}, cramChallenge: gotCh, cramAlg: alg}
		resp := client.computePasswordResponse()

		server := &Session{cramChallenge: challenge}
		assert.Truef(t, server.validateCRAM(secret, resp), "offer %q: server must accept the %s response", offer.opt, alg)
	}
}

// --- the local-error M_ERR: explicit M_ERR on local transfer failure ---

// TestRemoteEndedClassification pins the marker: a remote-origin termination
// (wrapped however deep) is recognised, a plain local error is not.
func TestRemoteEndedClassification(t *testing.T) {
	assert.True(t, isRemoteEnded(remoteEnded("remote busy: x")))
	assert.True(t, isRemoteEnded(fmt.Errorf("send %q: %w", "a.pkt", remoteEnded("server error: y"))))
	assert.False(t, isRemoteEnded(fmt.Errorf("local write failed")))
	// The wrapped text is unchanged, so err.Error() matchers still work.
	assert.Equal(t, "remote busy: x", remoteEnded("remote busy: x").Error())
}

// TestMaybeSendLocalErrorEmitsMErr: a local failure writes an explicit M_ERR
// (carrying the reason) and latches eobSent so the deferred Close adds no EOB.
func TestMaybeSendLocalErrorEmitsMErr(t *testing.T) {
	s, peer := testSession(t, SessionConfig{Addresses: []string{"999:1/469@fidonet"}})
	defer s.Close()
	defer peer.Close()

	// The goroutine exists because WriteFrame on the synchronous pipe
	// blocks until the peer reads; it must be JOINED before the deferred
	// Close so Close's sendEOB cannot race maybeSendLocalError's eobSent
	// access.
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.maybeSendLocalError(fmt.Errorf("disk read failed"))
	}()

	fr, err := ReadFrame(peer)
	require.NoError(t, err)
	assert.Equal(t, uint8(M_ERR), fr.Type)
	assert.Contains(t, string(fr.Data), "disk read failed")
	<-done
	assert.True(t, s.eobSent, "must latch eobSent so the deferred Close sends no M_EOB")
}

// TestMaybeSendLocalErrorSuppressed: a remote-ended error, or a session that
// already sent its terminal frame, writes NOTHING (the peer read times out).
func TestMaybeSendLocalErrorSuppressed(t *testing.T) {
	cases := map[string]func(s *Session) error{
		"remote-ended": func(s *Session) error { return remoteEnded("remote busy: x") },
		"already-eob": func(s *Session) error {
			s.eobSent = true
			return fmt.Errorf("local failure")
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			s, peer := testSession(t, SessionConfig{Addresses: []string{"999:1/469@fidonet"}})
			defer s.Close()
			defer peer.Close()

			err := setup(s)
			// Joined before the deferred Close (same reason as the
			// EmitsMErr test above): an unjoined goroutine races Close's
			// sendEOB on the eobSent field.
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.maybeSendLocalError(err)
			}()

			_ = peer.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			_, rerr := ReadFrame(peer)
			assert.Error(t, rerr, "nothing should be written → read must time out")
			<-done
		})
	}
}

// TestExchangeFilesSendsMErrOnLocalTimeout is the end-to-end proof of the local-error M_ERR:
// a send-pass M_GOT timeout (a LOCAL failure, before our M_EOB) makes
// ExchangeFiles emit M_ERR rather than the misleading M_EOB the deferred Close
// would otherwise send.
func TestExchangeFilesSendsMErrOnLocalTimeout(t *testing.T) {
	s, peer := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 100 * time.Millisecond,
	})
	defer s.Close()
	defer peer.Close()

	f := FileToSend{Name: "out.pkt", Data: []byte("payload"), Mtime: time.Unix(1700000000, 0)}

	saw := make(chan uint8, 1)
	go func() {
		// Read our M_FILE + data but never ACK; the client's TransferTimeout
		// fires and it must terminate the batch with M_ERR, not M_EOB.
		for {
			fr, err := ReadFrame(peer)
			if err != nil {
				saw <- 0xFF
				return
			}
			if fr.Command && (fr.Type == M_ERR || fr.Type == M_EOB) {
				saw <- fr.Type
				return
			}
		}
	}()

	_, _, _, err := s.ExchangeFiles([]FileToSend{f})
	require.Error(t, err)
	assert.Equal(t, uint8(M_ERR), <-saw, "local timeout must send M_ERR, not a misleading M_EOB")
}

// --- the local-error M_ERR, continued: the terminal write must stay DEADLINE-BOUNDED ---

// deadlineWitnessConn records the write deadline in effect at the entry of
// every Write, so a test can assert what protected the LAST (terminal) frame.
// Deadline calls are forwarded, so the wrapped conn behaves normally.
type deadlineWitnessConn struct {
	net.Conn
	mu      sync.Mutex
	current time.Time
	atWrite []time.Time
}

func (c *deadlineWitnessConn) note(t time.Time) {
	c.mu.Lock()
	c.current = t
	c.mu.Unlock()
}

func (c *deadlineWitnessConn) SetDeadline(t time.Time) error {
	c.note(t)
	return c.Conn.SetDeadline(t)
}

func (c *deadlineWitnessConn) SetWriteDeadline(t time.Time) error {
	c.note(t)
	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineWitnessConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.atWrite = append(c.atWrite, c.current)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *deadlineWitnessConn) lastWriteDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.atWrite) == 0 {
		return time.Time{}
	}
	return c.atWrite[len(c.atWrite)-1]
}

// TestTerminalMErrWriteIsDeadlineBounded pins the fix for the ~16-minute
// wedged session: exchangeDuplex's teardown must RE-ARM a short deadline
// before the local-error M_ERR defer writes its M_ERR, never CLEAR it.
//
// A cleared deadline is invisible on a healthy link — the write lands in the
// socket buffer instantly — and catastrophic on a blackholed one, where the
// kernel retransmits to tcp_retries2 exhaustion (~925 s on Linux) while the
// session slot stays pinned, long after TransferTimeout already failed the
// session. Observed: sessions of 985-1000 s each
// against a peer whose payload path was being killed in flight, and a 120 s
// TransferTimeout in force the whole time.
//
// Asserting on the deadline rather than on elapsed time is deliberate: a test
// that actually waited out an unbounded write would take ~15 minutes.
func TestTerminalMErrWriteIsDeadlineBounded(t *testing.T) {
	serverConn, peer := net.Pipe()
	witness := &deadlineWitnessConn{Conn: serverConn}
	s := NewSession(witness, SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		HandshakeTimeout: 5 * time.Second,
		TransferTimeout:  100 * time.Millisecond,
	})
	defer peer.Close()

	f := FileToSend{Name: "out.pkt", Data: []byte("payload"), Mtime: time.Unix(1700000000, 0)}

	// Read our M_FILE + data but never ACK, so the send pass fails LOCALLY on
	// its M_GOT timeout and the batch is terminated with M_ERR.
	saw := make(chan uint8, 1)
	go func() {
		for {
			fr, err := ReadFrame(peer)
			if err != nil {
				saw <- 0xFF
				return
			}
			if fr.Command && (fr.Type == M_ERR || fr.Type == M_EOB) {
				saw <- fr.Type
				return
			}
		}
	}()

	_, _, _, err := s.ExchangeFiles([]FileToSend{f})
	require.Error(t, err)
	require.Equal(t, uint8(M_ERR), <-saw, "the local timeout must terminate with M_ERR")

	// Sampled before the deferred Close, so this is the M_ERR's own deadline.
	dl := witness.lastWriteDeadline()
	require.False(t, dl.IsZero(),
		"the terminal M_ERR was written with the deadline CLEARED — that is what pinned a blackholed session for ~16 min")
	assert.True(t, dl.After(time.Now()),
		"the re-armed deadline must still be in the future when the M_ERR is written")
	assert.False(t, dl.After(time.Now().Add(terminalWriteTimeout)),
		"the terminal write must be bounded by terminalWriteTimeout, not something longer")

	_ = s.Close()
}

// TestCloseEOBWriteIsDeadlineBounded is the same contract for the OTHER
// terminal frame: Close's parting M_EOB. Close is reached on paths that never
// ran exchangeDuplex's teardown (a handshake failure), so it arms its own
// write deadline rather than inheriting a finished phase's — or none.
func TestCloseEOBWriteIsDeadlineBounded(t *testing.T) {
	serverConn, peer := net.Pipe()
	witness := &deadlineWitnessConn{Conn: serverConn}
	s := NewSession(witness, SessionConfig{Addresses: []string{"999:1/469@fidonet"}})

	// No deadline has ever been armed on this conn — the shape a pre-transfer
	// failure leaves behind.
	read := make(chan struct{})
	go func() {
		defer close(read)
		_, _ = ReadFrame(peer) // drain the M_EOB so the pipe write completes
	}()

	_ = s.Close()
	<-read
	_ = peer.Close()

	dl := witness.lastWriteDeadline()
	require.False(t, dl.IsZero(), "Close's M_EOB must not be written with no deadline at all")
	assert.False(t, dl.After(time.Now().Add(terminalWriteTimeout)),
		"Close's terminal write must be bounded by terminalWriteTimeout")
}
