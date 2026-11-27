package binkp

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// rawCmdFrame hand-builds the on-wire bytes of a command frame with an
// arbitrary argument payload — including a trailing NUL that the normal
// Cmd* builders + WriteFrame would never emit. Layout:
//
//	[2-byte big-endian header: 0x8000 | dataLen] [type byte] [args...]
//
// where dataLen = 1 + len(args). Used to exercise the FTS-1026
// command-argument NUL normalisation in ReadFrame.
func rawCmdFrame(typ uint8, args []byte) []byte {
	dataLen := 1 + len(args)
	buf := make([]byte, 2+dataLen)
	binary.BigEndian.PutUint16(buf[0:2], uint16(dataLen)|0x8000)
	buf[2] = typ
	copy(buf[3:], args)
	return buf
}

func TestReadWriteCommandFrame(t *testing.T) {
	var buf bytes.Buffer

	// Write a command frame
	frame := CmdNUL("SYS", "Test System")
	err := WriteFrame(&buf, frame)
	require.NoError(t, err)

	// Read it back
	got, err := ReadFrame(&buf)
	require.NoError(t, err)

	assert.True(t, got.Command)
	assert.Equal(t, uint8(M_NUL), got.Type)
	assert.Equal(t, "SYS Test System", string(got.Data))
}

func TestReadWriteDataFrame(t *testing.T) {
	var buf bytes.Buffer

	data := []byte("hello world file data")
	frame := NewDataFrame(data)
	err := WriteFrame(&buf, frame)
	require.NoError(t, err)

	got, err := ReadFrame(&buf)
	require.NoError(t, err)

	assert.False(t, got.Command)
	assert.Equal(t, data, got.Data)
}

func TestReadWriteMultipleFrames(t *testing.T) {
	var buf bytes.Buffer

	frames := []*Frame{
		CmdNUL("SYS", "MyBBS"),
		CmdNUL("ZYZ", "SysOp"),
		CmdADR("999:1/469@fidonet"),
		CmdPWD("secret"),
		CmdOK(),
		CmdEOB(),
	}

	for _, f := range frames {
		require.NoError(t, WriteFrame(&buf, f))
	}

	for i, expected := range frames {
		got, err := ReadFrame(&buf)
		require.NoError(t, err, "frame %d", i)
		assert.Equal(t, expected.Type, got.Type, "frame %d type", i)
		assert.True(t, got.Command, "frame %d should be command", i)
	}

	// Next read should be EOF
	_, err := ReadFrame(&buf)
	assert.Equal(t, io.EOF, err)
}

func TestReadFrameEmpty(t *testing.T) {
	var buf bytes.Buffer
	_, err := ReadFrame(&buf)
	assert.Equal(t, io.EOF, err)
}

func TestParseNUL(t *testing.T) {
	tests := []struct {
		data      string
		wantKey   string
		wantValue string
	}{
		{"SYS Test BBS", "SYS", "Test BBS"},
		{"ZYZ Joe Sysop", "ZYZ", "Joe Sysop"},
		{"just-a-value", "", "just-a-value"},
		{"KEY value", "KEY", "value"},
	}

	for _, tt := range tests {
		key, value := ParseNUL([]byte(tt.data))
		assert.Equal(t, tt.wantKey, key, "key for %q", tt.data)
		assert.Equal(t, tt.wantValue, value, "value for %q", tt.data)
	}
}

func TestParseAddresses(t *testing.T) {
	addrs := ParseAddresses([]byte("999:1/469@fidonet 999:1/1042@fidonet"))
	assert.Equal(t, []string{"999:1/469@fidonet", "999:1/1042@fidonet"}, addrs)

	// With null bytes (some implementations)
	addrs = ParseAddresses([]byte("999:1/469\x00"))
	assert.Equal(t, []string{"999:1/469"}, addrs)

	// Empty
	addrs = ParseAddresses([]byte(""))
	assert.Nil(t, addrs)
}

func TestParseFILE(t *testing.T) {
	tests := []struct {
		data      string
		wantName  string
		wantSize  int64
		wantTS    int64
		wantOff   int64
		wantError bool
	}{
		{"test.pkt 1234 1700000000 0", "test.pkt", 1234, 1700000000, 0, false},
		{"bundle.mo0 5678 1700000000", "bundle.mo0", 5678, 1700000000, 0, false},
		{"resume.pkt 1000 1700000000 500", "resume.pkt", 1000, 1700000000, 500, false},
		{"toofew", "", 0, 0, 0, true},
	}

	for _, tt := range tests {
		name, size, ts, off, err := ParseFILE([]byte(tt.data))
		if tt.wantError {
			assert.Error(t, err, "for %q", tt.data)
		} else {
			require.NoError(t, err, "for %q", tt.data)
			assert.Equal(t, tt.wantName, name)
			assert.Equal(t, tt.wantSize, size)
			assert.Equal(t, tt.wantTS, ts)
			assert.Equal(t, tt.wantOff, off)
		}
	}
}

// TestParseGET pins M_GET's strict four-field shape. Unlike M_FILE, the
// offset is the whole point of the command, so a three-field frame is an
// error rather than an offset-0 default (which would let send-side resume
// retransmit from a guessed offset).
func TestParseGET(t *testing.T) {
	tests := []struct {
		data      string
		wantName  string
		wantSize  int64
		wantTS    int64
		wantOff   int64
		wantError bool
	}{
		{"config.sys 125 2476327846 100", "config.sys", 125, 2476327846, 100, false},
		{"a.pkt 10 1700000000 0", "a.pkt", 10, 1700000000, 0, false},
		{"a.pkt 10 1700000000", "", 0, 0, 0, true},  // missing offset → reject
		{"a.pkt 10", "", 0, 0, 0, true},             // too few
		{"justname", "", 0, 0, 0, true},             // too few
		{"a.pkt x 1700000000 0", "", 0, 0, 0, true}, // bad size
	}

	for _, tt := range tests {
		name, size, ts, off, err := ParseGET([]byte(tt.data))
		if tt.wantError {
			assert.Error(t, err, "for %q", tt.data)
			continue
		}
		require.NoError(t, err, "for %q", tt.data)
		assert.Equal(t, tt.wantName, name)
		assert.Equal(t, tt.wantSize, size)
		assert.Equal(t, tt.wantTS, ts)
		assert.Equal(t, tt.wantOff, off)
	}
}

// TestCmdGETParseGETRoundTrip proves CmdGET emits exactly what ParseGET
// reads back, including a non-zero offset.
func TestCmdGETParseGETRoundTrip(t *testing.T) {
	frame := CmdGET("bundle.su0", 4096, 1700000000, 1500)
	require.True(t, frame.Command)
	assert.Equal(t, uint8(M_GET), frame.Type)

	name, size, ts, off, err := ParseGET(frame.Data)
	require.NoError(t, err)
	assert.Equal(t, "bundle.su0", name)
	assert.Equal(t, int64(4096), size)
	assert.Equal(t, int64(1700000000), ts)
	assert.Equal(t, int64(1500), off)
}

// --- FTS-1026 command-argument NUL normalisation ---

func TestReadFrameTrimsTrailingNULOnCommandFrame(t *testing.T) {
	raw := rawCmdFrame(M_ADR, []byte("999:2/100@fidonet\x00"))
	f, err := ReadFrame(bytes.NewReader(raw))
	require.NoError(t, err)
	assert.True(t, f.Command)
	assert.Equal(t, uint8(M_ADR), f.Type)
	assert.Equal(t, "999:2/100@fidonet", string(f.Data))
}

func TestReadFrameTrimsMultipleTrailingNULs(t *testing.T) {
	raw := rawCmdFrame(M_PWD, []byte("TestPw42\x00\x00"))
	f, err := ReadFrame(bytes.NewReader(raw))
	require.NoError(t, err)
	assert.Equal(t, "TestPw42", string(f.Data))
}

func TestReadFramePreservesEmbeddedNULOnCommandFrame(t *testing.T) {
	// Trailing-only: an embedded NUL is left intact (the caller's policy
	// decides what to do with it downstream; ReadFrame does not drop it).
	raw := rawCmdFrame(M_NUL, []byte("a\x00b"))
	f, err := ReadFrame(bytes.NewReader(raw))
	require.NoError(t, err)
	assert.Equal(t, "a\x00b", string(f.Data))
}

func TestReadFramePreservesNULInDataFrame(t *testing.T) {
	// The load-bearing negative test: file content is binary, so a
	// trailing NUL in a DATA frame is real payload and must survive.
	var buf bytes.Buffer
	require.NoError(t, WriteFrame(&buf, NewDataFrame([]byte("PKT\x00"))))
	f, err := ReadFrame(&buf)
	require.NoError(t, err)
	assert.False(t, f.Command)
	assert.Equal(t, []byte("PKT\x00"), f.Data)
}

// TestReadFrameThenParseFILE proves the boundary end-to-end: a wire
// M_FILE carrying the FTS-1026 terminator is normalised by ReadFrame
// BEFORE ParseFILE runs — not papered over by fmt.Sscanf inside it.
func TestReadFrameThenParseFILE(t *testing.T) {
	raw := rawCmdFrame(M_FILE, []byte("a.txt 10 1700000000\x00"))
	f, err := ReadFrame(bytes.NewReader(raw))
	require.NoError(t, err)
	assert.Equal(t, "a.txt 10 1700000000", string(f.Data))

	name, size, ts, off, err := ParseFILE(f.Data)
	require.NoError(t, err)
	assert.Equal(t, "a.txt", name)
	assert.Equal(t, int64(10), size)
	assert.Equal(t, int64(1700000000), ts)
	assert.Equal(t, int64(0), off)
}

func TestReadFrameThenParseGOT(t *testing.T) {
	raw := rawCmdFrame(M_GOT, []byte("a.txt 10 1700000000\x00"))
	f, err := ReadFrame(bytes.NewReader(raw))
	require.NoError(t, err)
	assert.Equal(t, "a.txt 10 1700000000", string(f.Data))

	name, size, ts, err := ParseGOT(f.Data)
	require.NoError(t, err)
	assert.Equal(t, "a.txt", name)
	assert.Equal(t, int64(10), size)
	assert.Equal(t, int64(1700000000), ts)
}

// Parser-local tolerance: ParseFILE/ParseGOT trim the terminator
// themselves, so they are correct for callers that bypass ReadFrame
// (other transports, fuzzers, direct unit tests) — not reliant on
// fmt.Sscanf's incidental lenience.
func TestParseFILETolerantOfTrailingNUL(t *testing.T) {
	name, size, ts, off, err := ParseFILE([]byte("a.txt 10 1700000000\x00"))
	require.NoError(t, err)
	assert.Equal(t, "a.txt", name)
	assert.Equal(t, int64(10), size)
	assert.Equal(t, int64(1700000000), ts)
	assert.Equal(t, int64(0), off)
}

func TestParseGOTTolerantOfTrailingNUL(t *testing.T) {
	name, size, ts, err := ParseGOT([]byte("a.txt 10 1700000000\x00"))
	require.NoError(t, err)
	assert.Equal(t, "a.txt", name)
	assert.Equal(t, int64(10), size)
	assert.Equal(t, int64(1700000000), ts)
}

func TestFrameString(t *testing.T) {
	f := CmdNUL("SYS", "TestBBS")
	assert.Contains(t, f.String(), "M_NUL")

	f = NewDataFrame([]byte("test"))
	assert.Contains(t, f.String(), "DATA")
	assert.Contains(t, f.String(), "4 bytes")
}

func TestWriteFrameTooLarge(t *testing.T) {
	var buf bytes.Buffer
	data := make([]byte, MaxFrameSize+1)
	err := WriteFrame(&buf, NewDataFrame(data))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "too large")
}

func TestCmdERR(t *testing.T) {
	frame := CmdERR("bad password")
	assert.Equal(t, uint8(M_ERR), frame.Type)
	assert.True(t, frame.Command)
	assert.Equal(t, "bad password", string(frame.Data))
}

func TestCmdGOT(t *testing.T) {
	frame := CmdGOT("test.pkt", 1234, 1700000000)
	assert.Equal(t, uint8(M_GOT), frame.Type)
	assert.Equal(t, "test.pkt 1234 1700000000", string(frame.Data))
}
