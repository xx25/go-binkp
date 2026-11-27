package binkp

// Binkp specification conformance tests, part 1:
//   F1  — CRAM `lsthf` slash-list parse (no silent plaintext downgrade)
//   F2  — FTS-1026 §5 filename escaping (round-trip incl. legacy \20)
//   F9  — numeric-argument sign/domain validation
//   F10 — zero-length command frame silently dropped, not a session kill
//   F8  — M_BSY honored in the transfer subloops
//

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// --- F1: CRAM lsthf slash-list parse ---

func TestExtractCRAMChallengeListForms(t *testing.T) {
	// A known challenge so we can assert the decoded bytes round-trip.
	want := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33}
	hexCh := hex.EncodeToString(want)

	tests := []struct {
		name   string
		opt    string
		wantOK bool
	}{
		{"bare MD5 (binkd/jNode regression)", "CRAM-MD5-" + hexCh, true},
		{"SHA1-preferred, MD5 capable", "CRAM-SHA1/MD5-" + hexCh, true},
		{"MD5-preferred, SHA1 too", "CRAM-MD5/SHA1-" + hexCh, true},
		{"three algos incl MD5", "CRAM-SHA256/SHA1/MD5-" + hexCh, true},
		{"lowercase md5 token", "CRAM-sha1/md5-" + hexCh, true},
		{"mixed with other OPTs", "NR CRAM-SHA1/MD5-" + hexCh, true},
		{"SHA1 only — now supported", "CRAM-SHA1-" + hexCh, true},
		{"SHA256 only — unsupported algo", "CRAM-SHA256-" + hexCh, false},
		{"no challenge segment", "CRAM-MD5", false},
		{"non-hex challenge", "CRAM-MD5-nothex!!", false},
		{"unrelated OPT", "NR", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, ok := extractCRAMChallenge(tt.opt)
			assert.Equal(t, tt.wantOK, ok)
			if tt.wantOK {
				assert.Equal(t, want, got)
			}
		})
	}
}

// TestCRAMListNoPlaintextDowngrade is the security-critical pin: when a peer
// offers MD5 inside a SHA1-preferred list, the client MUST recognise the
// challenge and answer with a CRAM-MD5 digest — never silently fall back to
// shipping the secret in plaintext.
func TestCRAMListNoPlaintextDowngrade(t *testing.T) {
	challenge := []byte("sixteen-byte-cha")
	hexCh := hex.EncodeToString(challenge)

	s := &Session{config: SessionConfig{SessionPassword: "s3cret"}}
	// Mirror processHandshakeNUL: capture the challenge AND selected alg.
	got, alg, ok := extractCRAMChallenge("CRAM-SHA1/MD5-" + hexCh)
	require.True(t, ok, "MD5-in-list challenge must be recognised")
	require.Equal(t, "SHA1", alg, "SHA1 offered first → select SHA1")
	s.cramChallenge, s.cramAlg = got, alg

	resp := s.computePasswordResponse()
	assert.Truef(t, strings.HasPrefix(resp, "CRAM-"),
		"response must be a CRAM digest, got %q (plaintext downgrade!)", resp)
	assert.NotEqual(t, "s3cret", resp, "must not send the plaintext secret")
}

// A caller with no password answers a CRAM challenge with the digest of the
// no-password word "-" — what binkd sends and what MBSE and FTNd verify for
// a caller they hold no password for. The digest of "" got "Bad password"
// from both (the link-request callback, a password-less direct dial).
func TestPasswordlessCallerAnswersCRAMWithTheDashDigest(t *testing.T) {
	challenge := []byte("sixteen-byte-cha")
	s := &Session{config: SessionConfig{}}
	s.cramChallenge, s.cramAlg = challenge, "MD5"

	assert.Equal(t, cramComputeDigest("MD5", "-", challenge), s.computePasswordResponse())
	assert.NotEqual(t, cramComputeDigest("MD5", "", challenge), s.computePasswordResponse())

	// No challenge: the plain word, as before.
	s.cramChallenge = nil
	assert.Equal(t, "-", s.computePasswordResponse())
}

// The answerer's side of the same convention, on the static-map path: a
// peer configured with NO secret ("" or "-", by address or by wildcard)
// authenticates whatever it answers our challenge with — the digest of
// "-" (binkd), the digest of "" (some older mailers),
// or the plain word — and never strongly. A real secret is still compared.
func TestStaticMapNoPasswordAcceptsEitherCRAMAnswer(t *testing.T) {
	challenge := []byte("sixteen-byte-cha")
	const peer = "999:1/1042@fidonet"
	for _, tc := range []struct {
		name      string
		passwords map[string]string
	}{
		{"empty by address", map[string]string{peer: ""}},
		{"dash by address", map[string]string{peer: "-"}},
		{"empty wildcard", map[string]string{"*": ""}},
	} {
		for _, offered := range []string{
			cramComputeDigest("MD5", "-", challenge),
			cramComputeDigest("MD5", "", challenge),
			"-",
		} {
			s := &Session{config: SessionConfig{Passwords: tc.passwords}, cramChallenge: challenge}
			s.remoteInfo.Addresses = []string{peer}
			s.remoteInfo.Password = offered
			require.NoErrorf(t, s.validatePassword(), "%s, offered %q", tc.name, offered)
			assert.True(t, s.PasswordValidated())
			assert.False(t, s.StrongAuthenticated(), "no secret is never strong")
		}
	}

	s := &Session{config: SessionConfig{Passwords: map[string]string{peer: "s3cret"}}, cramChallenge: challenge}
	s.remoteInfo.Addresses = []string{peer}
	s.remoteInfo.Password = cramComputeDigest("MD5", "-", challenge)
	require.Error(t, s.validatePassword(), "a configured secret is still compared")
}

// --- F2: FTS-1026 §5 filename escaping ---

func TestEscapeBinkpName(t *testing.T) {
	tests := []struct {
		in, out string
	}{
		{"bundle.mo0", "bundle.mo0"}, // space-free printable: byte-identical
		{"a b.pkt", `a\x20b.pkt`},    // space → \x20
		{`a\b.pkt`, `a\x5cb.pkt`},    // backslash → \x5c
		{"a\tb", `a\x09b`},           // control byte → \xHH
		{"x\x7fy", `x\x7fy`},         // DEL is non-printable
		{"plain", "plain"},           // fast path, no alloc
		{"two words here", `two\x20words\x20here`},
	}
	for _, tt := range tests {
		assert.Equalf(t, tt.out, escapeBinkpName(tt.in), "escape %q", tt.in)
	}
}

func TestUnescapeBinkpName(t *testing.T) {
	tests := []struct {
		in, out string
	}{
		{"bundle.mo0", "bundle.mo0"},
		{`a\x20b.pkt`, "a b.pkt"},
		{`a\x5cb.pkt`, `a\b.pkt`},
		{`a\X20b`, "a b"},          // uppercase \X accepted
		{`a\20b`, "a b"},           // legacy \HH (no x) accepted on decode
		{`a\5cb`, `a\b`},           // legacy backslash escape
		{`trailing\`, `trailing\`}, // lone trailing backslash kept literal
		{`bad\zz`, `bad\zz`},       // not valid hex → literal backslash kept
	}
	for _, tt := range tests {
		assert.Equalf(t, tt.out, unescapeBinkpName(tt.in), "unescape %q", tt.in)
	}
}

// TestFilenameEscapeRoundTrip proves Cmd* emit exactly what Parse* read back
// for a name carrying both a space and a backslash — through all three
// frame shapes.
func TestFilenameEscapeRoundTrip(t *testing.T) {
	const tricky = `weird name\with space.pkt`
	const mtime = int64(1700000000)

	t.Run("M_FILE", func(t *testing.T) {
		f := CmdFILE(tricky, 100, mtime, 50)
		assert.NotContains(t, string(f.Data), tricky, "raw name must be escaped on the wire")
		name, size, ts, off, err := ParseFILE(f.Data)
		require.NoError(t, err)
		assert.Equal(t, tricky, name)
		assert.Equal(t, int64(100), size)
		assert.Equal(t, mtime, ts)
		assert.Equal(t, int64(50), off)
	})
	t.Run("M_GOT", func(t *testing.T) {
		f := CmdGOT(tricky, 100, mtime)
		name, size, ts, err := ParseGOT(f.Data)
		require.NoError(t, err)
		assert.Equal(t, tricky, name)
		assert.Equal(t, int64(100), size)
		assert.Equal(t, mtime, ts)
	})
	t.Run("M_GET", func(t *testing.T) {
		f := CmdGET(tricky, 100, mtime, 50)
		name, size, ts, off, err := ParseGET(f.Data)
		require.NoError(t, err)
		assert.Equal(t, tricky, name)
		assert.Equal(t, int64(100), size)
		assert.Equal(t, mtime, ts)
		assert.Equal(t, int64(50), off)
	})
}

// TestFilenameSpaceFreeByteIdentical is the no-regression pin: the
// overwhelmingly common space-free name must serialize exactly as before.
func TestFilenameSpaceFreeByteIdentical(t *testing.T) {
	f := CmdFILE("a1b2c3d4.mo0", 5678, 1700000000, 0)
	assert.Equal(t, "a1b2c3d4.mo0 5678 1700000000 0", string(f.Data))
}

// TestParseFILEDecodesLegacyEscapeForm: a peer that emits the legacy \HH
// (no x) escape is decoded for compatibility.
func TestParseFILEDecodesLegacyEscapeForm(t *testing.T) {
	name, _, _, _, err := ParseFILE([]byte(`a\20b.pkt 10 1700000000 0`))
	require.NoError(t, err)
	assert.Equal(t, "a b.pkt", name)
}

// --- F9: numeric-argument sign/domain validation ---

func TestParseNumericArgValidation(t *testing.T) {
	t.Run("M_FILE rejects negative size", func(t *testing.T) {
		_, _, _, _, err := ParseFILE([]byte("a.pkt -1 1700000000 0"))
		assert.Error(t, err)
	})
	t.Run("M_FILE rejects negative timestamp", func(t *testing.T) {
		_, _, _, _, err := ParseFILE([]byte("a.pkt 10 -5 0"))
		assert.Error(t, err)
	})
	t.Run("M_FILE rejects offset < -1", func(t *testing.T) {
		_, _, _, _, err := ParseFILE([]byte("a.pkt 10 1700000000 -2"))
		assert.Error(t, err)
	})
	t.Run("M_FILE allows -1 NR sentinel", func(t *testing.T) {
		name, _, _, off, err := ParseFILE([]byte("a.pkt 10 1700000000 -1"))
		require.NoError(t, err)
		assert.Equal(t, "a.pkt", name)
		assert.Equal(t, int64(-1), off)
	})
	t.Run("M_GET rejects negative offset (no NR sentinel)", func(t *testing.T) {
		_, _, _, _, err := ParseGET([]byte("a.pkt 10 1700000000 -1"))
		assert.Error(t, err)
	})
	t.Run("M_GET rejects negative size", func(t *testing.T) {
		_, _, _, _, err := ParseGET([]byte("a.pkt -1 1700000000 0"))
		assert.Error(t, err)
	})
	t.Run("M_GOT rejects negative size", func(t *testing.T) {
		_, _, _, err := ParseGOT([]byte("a.pkt -1 1700000000"))
		assert.Error(t, err)
	})
	t.Run("M_GOT rejects negative timestamp", func(t *testing.T) {
		_, _, _, err := ParseGOT([]byte("a.pkt 10 -1"))
		assert.Error(t, err)
	})
}

// TestParseNumericArgRejectsGarbage pins the strict-parse MUST: a numeric
// argument with trailing junk ("10junk") or that is not a number at all must
// be REJECTED, not silently truncated to its leading digits the way
// fmt.Sscanf("%d", …) did. Covers all three parsers and every numeric field.
func TestParseNumericArgRejectsGarbage(t *testing.T) {
	t.Run("M_FILE size with trailing junk", func(t *testing.T) {
		_, _, _, _, err := ParseFILE([]byte("a.pkt 10junk 1700000000 0"))
		assert.Error(t, err)
	})
	t.Run("M_FILE timestamp non-numeric", func(t *testing.T) {
		_, _, _, _, err := ParseFILE([]byte("a.pkt 10 notanumber 0"))
		assert.Error(t, err)
	})
	t.Run("M_FILE offset with trailing junk", func(t *testing.T) {
		_, _, _, _, err := ParseFILE([]byte("a.pkt 10 1700000000 5x"))
		assert.Error(t, err)
	})
	t.Run("M_FILE decimal size", func(t *testing.T) {
		_, _, _, _, err := ParseFILE([]byte("a.pkt 10.5 1700000000 0"))
		assert.Error(t, err)
	})
	t.Run("M_GET size with trailing junk", func(t *testing.T) {
		_, _, _, _, err := ParseGET([]byte("a.pkt 10junk 1700000000 0"))
		assert.Error(t, err)
	})
	t.Run("M_GET offset with trailing junk", func(t *testing.T) {
		_, _, _, _, err := ParseGET([]byte("a.pkt 10 1700000000 0xff"))
		assert.Error(t, err)
	})
	t.Run("M_GOT size with trailing junk", func(t *testing.T) {
		_, _, _, err := ParseGOT([]byte("a.pkt 10junk 1700000000"))
		assert.Error(t, err)
	})
}

// TestParseFILEOverflowRejected pins the parseWireInt overflow reject
// (FTS-1026 line 512-513 MUST) so a future parser swap can't silently lose
// it — a size past math.MaxInt64 must skip the file, never wrap.
func TestParseFILEOverflowRejected(t *testing.T) {
	_, _, _, _, err := ParseFILE([]byte("a.pkt 99999999999999999999 1700000000 0"))
	assert.Error(t, err, "size past int64 max must be rejected (overflow)")
}

// --- F10: zero-length command frame silently dropped ---

// zeroLenCmdFrame is the 2-byte on-wire form of an obsolete size-0 command
// frame: a header with the command bit set and a zero length, no body.
func zeroLenCmdFrame() []byte {
	buf := make([]byte, 2)
	binary.BigEndian.PutUint16(buf, 0x8000) // command flag, dataLen 0
	return buf
}

func TestReadFrameSkipsZeroLengthCommandFrame(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(zeroLenCmdFrame())                                 // obsolete — must be dropped
	require.NoError(t, WriteFrame(&buf, CmdNUL("SYS", "After"))) // the real frame

	f, wire, err := ReadFrameWire(&buf)
	require.NoError(t, err, "a zero-length command frame must NOT kill the read")
	assert.True(t, f.Command)
	assert.Equal(t, uint8(M_NUL), f.Type)
	assert.Equal(t, "SYS After", string(f.Data))
	// Wire accounting includes the 2 skipped bytes plus the real frame's
	// on-wire size: 2 header + 1 type byte + 9 arg bytes ("SYS After").
	assert.Equal(t, 2+(2+1+9), wire)
}

func TestReadFrameSkipsMultipleZeroLengthCommandFrames(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(zeroLenCmdFrame())
	buf.Write(zeroLenCmdFrame())
	require.NoError(t, WriteFrame(&buf, CmdEOB()))

	f, err := ReadFrame(&buf)
	require.NoError(t, err)
	assert.Equal(t, uint8(M_EOB), f.Type)
}

// TestReadFrameSkipsZeroLengthDataFrame: FTS-1026 §4's drop rule is on SIZE,
// not the command bit, so an obsolete size-0 DATA frame is dropped too — the
// next real frame is returned, not a spurious empty data frame.
func TestReadFrameSkipsZeroLengthDataFrame(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x00}) // size-0 data frame: header only, no command bit
	require.NoError(t, WriteFrame(&buf, CmdEOB()))

	f, wire, err := ReadFrameWire(&buf)
	require.NoError(t, err)
	assert.True(t, f.Command)
	assert.Equal(t, uint8(M_EOB), f.Type)
	assert.Equal(t, 2+(2+1), wire) // 2 skipped + (2 header + 1 type byte)
}

// TestReceiveFilesToleratesZeroLengthCommandFrame is the read-loop test: a
// stray obsolete frame interleaved in the transfer must not abort the batch.
func TestReceiveFilesToleratesZeroLengthCommandFrame(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()
	session.remoteInfo.Addresses = []string{"999:1/1042"}

	go func() {
		ReadFrame(clientConn) // our M_EOB
		// A stray obsolete zero-length command frame, then a clean EOB.
		clientConn.Write(zeroLenCmdFrame())
		WriteFrame(clientConn, CmdEOB())
	}()

	files, err := session.ReceiveFiles()
	require.NoError(t, err)
	assert.Empty(t, files)
}

// --- F8: M_BSY honored in the transfer subloops ---

// TestReceiveBusyMidFile injects M_BSY while the body is still streaming
// (streamFileBody). It must surface as a clean "remote busy" abort.
func TestReceiveBusyMidFile(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()
	session.remoteInfo.Addresses = []string{"999:1/1042"}

	go func() {
		ReadFrame(clientConn) // our M_EOB
		// Announce a 100-byte file, send 10, then bail with M_BSY mid-body.
		WriteFrame(clientConn, CmdFILE("big.pkt", 100, 1700000000, 0))
		WriteFrame(clientConn, NewDataFrame(make([]byte, 10)))
		WriteFrame(clientConn, CmdBSY("busy now"))
	}()

	_, err := session.ReceiveFiles()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "busy")
}

// TestDrainBusyBeforeExchange injects M_BSY in the post-EOB drain before any
// dual-EOB exchange completed — it must be fatal (drainPostEOB). With no
// files to send, ExchangeFiles emits our M_EOB and drains; the peer replies
// M_BSY instead of its own M_EOB.
func TestDrainBusyBeforeExchange(t *testing.T) {
	session, clientConn := testSession(t, SessionConfig{
		Addresses:       []string{"999:1/469@fidonet"},
		TransferTimeout: 5 * time.Second,
	})
	defer session.Close()
	defer clientConn.Close()

	go func() {
		ReadFrame(clientConn) // our M_EOB
		WriteFrame(clientConn, CmdBSY("busy before EOB"))
	}()

	_, _, _, err := session.ExchangeFiles(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "busy")
}
