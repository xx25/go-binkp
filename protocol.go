// Package binkp implements the BinkP (Binkley Protocol) for FTN transport.
// Reference: FTS-1026 (binkp/1.0), FSP-1024 (binkp/1.1)
package binkp

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// BinkP command frame types
const (
	M_NUL  = 0x00 // Information/comment
	M_ADR  = 0x01 // Address list
	M_PWD  = 0x02 // Password
	M_FILE = 0x03 // File information
	M_OK   = 0x04 // Handshake OK (password accepted)
	M_EOB  = 0x05 // End of batch
	M_GOT  = 0x06 // File received successfully
	M_ERR  = 0x07 // Fatal error
	M_BSY  = 0x08 // System busy
	M_GET  = 0x09 // Get file (resume)
	M_SKIP = 0x0A // Skip file
)

// MaxFrameSize is the maximum data size in a single BinkP frame (32767 bytes).
const MaxFrameSize = 0x7FFF

// Default BinkP port
const DefaultPort = 24554

// Frame type names for debugging
var frameTypeNames = map[uint8]string{
	M_NUL:  "M_NUL",
	M_ADR:  "M_ADR",
	M_PWD:  "M_PWD",
	M_FILE: "M_FILE",
	M_OK:   "M_OK",
	M_EOB:  "M_EOB",
	M_GOT:  "M_GOT",
	M_ERR:  "M_ERR",
	M_BSY:  "M_BSY",
	M_GET:  "M_GET",
	M_SKIP: "M_SKIP",
}

// FrameTypeName returns the human-readable name for a frame type.
func FrameTypeName(t uint8) string {
	if name, ok := frameTypeNames[t]; ok {
		return name
	}
	return fmt.Sprintf("0x%02X", t)
}

// Frame represents a BinkP protocol frame.
type Frame struct {
	Type    uint8  // Frame type (M_NUL, M_ADR, etc.)
	Command bool   // True if command frame (bit 15 of header set)
	Data    []byte // Frame payload
}

// String returns a human-readable representation of the frame.
func (f *Frame) String() string {
	name := FrameTypeName(f.Type)
	if f.Command {
		if f.Type == M_NUL && len(f.Data) > 0 {
			return fmt.Sprintf("CMD:%s %s", name, string(f.Data))
		}
		return fmt.Sprintf("CMD:%s [%d bytes]", name, len(f.Data))
	}
	return fmt.Sprintf("DATA [%d bytes]", len(f.Data))
}

// ReadFrame reads a single BinkP frame from a reader.
// The BinkP frame format is:
//   - 2-byte header (big-endian): bit 15 = command flag, bits 14-0 = data length
//   - For command frames: first data byte is the command type, rest is arguments
//   - For data frames: all bytes are file data
func ReadFrame(r io.Reader) (*Frame, error) {
	f, _, err := ReadFrameWire(r)
	return f, err
}

// ReadFrameWire is ReadFrame plus the number of bytes consumed from r: the
// 2-byte header plus the on-wire data length BEFORE command-NUL
// normalization. Callers that count true wire bytes (the session tracer)
// must use this — frameWireSize recomputed from the returned Frame would
// undercount a NUL-terminated command frame (e.g. Radius/Argus M_PWD
// "secret\0"), since the terminator is stripped from Frame.Data.
//
// On a header read error the consumed count is 0 (plus any obsolete
// zero-length command frames silently dropped ahead of it, see below); on a
// body read error it is the bytes implied by the header (2 + dataLen) even
// though the body did not fully arrive — the header already committed that
// many wire bytes — likewise plus any dropped zero-length frames.
func ReadFrameWire(r io.Reader) (*Frame, int, error) {
	// FTS-1026 §4: a size-0 packet is obsolete and SHOULD be silently
	// dropped (treat its total frame length as 2 and ignore) for
	// compatibility with old implementations — emitting one MUST NOT kill
	// the session. This applies to BOTH command and data frames (the spec's
	// rule is on SIZE, not on the command bit). We loop past any such frame,
	// accumulating its 2 wire bytes into `skipped` so byte accounting stays
	// honest, and return the first real frame (plus skipped + its own size).
	skipped := 0
	for {
		// Read 2-byte header
		var header uint16
		if err := binary.Read(r, binary.BigEndian, &header); err != nil {
			if err == io.EOF {
				return nil, skipped, io.EOF
			}
			return nil, skipped, fmt.Errorf("read header: %w", err)
		}

		isCommand := (header & 0x8000) != 0
		// Header: bit 15 (0x8000) = command flag; bits 14-0 (0x7FFF) = data
		// length. Mask the full 0x7FFF — on the non-PLZ wire bit 14 (0x4000) is
		// a LENGTH bit, not a marker, so a 16384–32767-byte data frame legitimately
		// sets it (and our own sendChunkSize == 16384 == 0x4000 sets it on every
		// full chunk). FTS-1029 PLZ reclaims bit 14 as the compressed-frame marker,
		// but ONLY after OPT PLZ is bilaterally negotiated; a future PLZ build must
		// then cap data chunks to <= 0x3FFF and mask 0x3FFF here so the marker is
		// free of length data. Until PLZ exists, do NOT add a defensive "reject
		// 0x4000-set frames" check — it would reject our own standard chunk size
		// and break loopback. See FTS-1029.
		dataLen := int(header & 0x7FFF)
		wire := 2 + dataLen // true on-wire size: header + raw data length

		if dataLen == 0 {
			skipped += wire // obsolete size-0 frame (command or data): drop, read on
			continue
		}
		frame, frameWire, err := readFrameBody(r, isCommand, dataLen, wire)
		return frame, skipped + frameWire, err
	}
}

// readFrameBody reads the data portion of a frame whose header has already
// been parsed (isCommand / dataLen / wire). Split out of ReadFrameWire so the
// FTS-1026 §4 zero-length-command silent-drop loop stays a thin shell.
func readFrameBody(r io.Reader, isCommand bool, dataLen, wire int) (*Frame, int, error) {
	var data []byte
	var frameType uint8

	if dataLen > 0 {
		data = make([]byte, dataLen)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, wire, fmt.Errorf("read data (%d bytes): %w", dataLen, err)
		}

		if isCommand {
			frameType = data[0]
			data = data[1:]

			// FTS-1026: a binkp command argument "may be null-terminated
			// or not", and "the terminating null character (if any) is
			// either stripped or used ... as an end-of-line marker." We
			// strip it, so every command-frame parser sees normalised
			// text. Peers that null-terminate (Radius/Argus/Taurus, which
			// count the NUL in the length word)
			// are handled by spec, not by accident. DATA (file-content)
			// frames are NEVER trimmed: there a trailing NUL is real
			// payload.
			//
			// NB: wire (above) is computed from dataLen BEFORE this trim,
			// so the stripped terminator still counts toward wire bytes.
			data = bytes.TrimRight(data, "\x00")
		}
	}

	return &Frame{
		Type:    frameType,
		Command: isCommand,
		Data:    data,
	}, wire, nil
}

// WriteFrame writes a BinkP frame to a writer.
func WriteFrame(w io.Writer, frame *Frame) error {
	var fullData []byte
	if frame.Command {
		fullData = make([]byte, 1+len(frame.Data))
		fullData[0] = frame.Type
		copy(fullData[1:], frame.Data)
	} else {
		fullData = frame.Data
	}

	dataLen := len(fullData)
	if dataLen > MaxFrameSize {
		return fmt.Errorf("data too large: %d bytes (max %d)", dataLen, MaxFrameSize)
	}

	headerValue := uint16(dataLen)
	if frame.Command {
		headerValue |= 0x8000
	}

	if err := binary.Write(w, binary.BigEndian, headerValue); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	if dataLen > 0 {
		if _, err := w.Write(fullData); err != nil {
			return fmt.Errorf("write data: %w", err)
		}
	}

	return nil
}

// --- FTS-1026 §5 filename escaping ---

// escapeBinkpName encodes a filename for the wire per FTS-1026 §5: the space
// (the field separator) and the backslash (the escape character) MUST be
// escaped, and any byte outside the printable ASCII range 0x21–0x7e is
// likewise emitted as \xHH. Space → \x20 and backslash → \x5c are the two
// spec-named cases; the range rule also catches control bytes and high-bit
// names. A space-free printable name — the only kind FTN bundle/PKT/TIC
// traffic ever uses — passes through byte-identical (no allocation).
func escapeBinkpName(name string) string {
	needs := false
	for i := 0; i < len(name); i++ {
		if c := name[i]; c <= 0x20 || c >= 0x7f || c == '\\' {
			needs = true
			break
		}
	}
	if !needs {
		return name
	}
	var b strings.Builder
	b.Grow(len(name) + 8)
	for i := 0; i < len(name); i++ {
		if c := name[i]; c <= 0x20 || c >= 0x7f || c == '\\' {
			fmt.Fprintf(&b, "\\x%02x", c)
		} else {
			b.WriteByte(name[i])
		}
	}
	return b.String()
}

// unescapeBinkpName reverses escapeBinkpName: each \xHH (backslash, x, two hex
// digits) becomes the decoded byte. The legacy \HH form (no x — some old
// encoders) is accepted on input for compatibility but is never emitted. A
// backslash that introduces neither valid form is left literal (a malformed
// name we cannot improve on, surfaced rather than silently mangled).
//
// Decode runs on an ALREADY-split field: the escaped form contains no literal
// spaces, so callers MUST split on whitespace first and unescape only the
// filename field (FTS-1026 §5; unescaping before the split would re-introduce
// the very spaces the escaping hid).
func unescapeBinkpName(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			i++
			continue
		}
		// \xHH
		if i+3 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') {
			if dec, err := hex.DecodeString(s[i+2 : i+4]); err == nil {
				b.WriteByte(dec[0])
				i += 4
				continue
			}
		}
		// legacy \HH (no x)
		if i+2 < len(s) {
			if dec, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				b.WriteByte(dec[0])
				i += 3
				continue
			}
		}
		// lone / malformed backslash — keep it literal
		b.WriteByte('\\')
		i++
	}
	return b.String()
}

// peerWireForm rewrites the filename escapes of an outbound M_FILE / M_GOT /
// M_SKIP / M_GET into the pre-FTS-1026 \HH form for a peer that reads only
// that (internetRex); every other frame, and every frame to any other
// peer, is returned unchanged.
//
// Internet Rex 2.31 is that peer, measured in the test zone: it sends a space
// as "my\20file.txt" and reads only \HH back. Our "a\x20long.txt" was stored
// as "a", a UTF-8 name's "\xd1\x84..." as an empty one ("Couldn't create
// file"), and our M_GOT "my\x20file.txt" matched nothing in its send list, so
// Rex kept the file for a resend. escapeBinkpName emits a backslash ONLY as
// the lead of an \xHH (a literal one is \x5c), so dropping each "x" is exact,
// and unescapeBinkpName already reads \HH, so the peer's echo still matches.
func (s *Session) peerWireForm(f *Frame) *Frame {
	if f == nil || !s.internetRex || !f.Command {
		return f
	}
	switch f.Type {
	case M_FILE, M_GOT, M_SKIP, M_GET:
	default:
		return f
	}
	name, rest, ok := bytes.Cut(f.Data, []byte(" "))
	if !ok || !bytes.Contains(name, []byte(`\x`)) {
		return f
	}
	data := bytes.ReplaceAll(name, []byte(`\x`), []byte(`\`))
	data = append(append(data, ' '), rest...)
	return &Frame{Type: f.Type, Command: true, Data: data}
}

// --- Frame constructors ---

// NewCommandFrame creates a command frame of the given type.
func NewCommandFrame(cmdType uint8, data []byte) *Frame {
	return &Frame{Type: cmdType, Command: true, Data: data}
}

// NewDataFrame creates a data frame with file content.
func NewDataFrame(data []byte) *Frame {
	return &Frame{Command: false, Data: data}
}

// CmdNUL creates an M_NUL frame with "KEY value" format.
func CmdNUL(key, value string) *Frame {
	return NewCommandFrame(M_NUL, []byte(fmt.Sprintf("%s %s", key, value)))
}

// CmdADR creates an M_ADR frame with address list.
func CmdADR(addresses ...string) *Frame {
	return NewCommandFrame(M_ADR, []byte(strings.Join(addresses, " ")))
}

// CmdPWD creates an M_PWD frame.
func CmdPWD(password string) *Frame {
	return NewCommandFrame(M_PWD, []byte(password))
}

// CmdOK creates an M_OK frame with no argument.
func CmdOK() *Frame {
	return NewCommandFrame(M_OK, nil)
}

// CmdOKSecure creates an M_OK frame carrying the binkd-convention
// security argument ("secure" / "non-secure", FRL-1018) so the caller
// learns whether the answerer treated the session as password-protected.
// The answerer (server side) emits this; a bare CmdOK() peer is handled
// leniently by the caller (recordRemoteOK leaves the verdict unknown).
func CmdOKSecure(secure bool) *Frame {
	arg := "non-secure"
	if secure {
		arg = "secure"
	}
	return NewCommandFrame(M_OK, []byte(arg))
}

// CmdERR creates an M_ERR frame with error message.
func CmdERR(message string) *Frame {
	return NewCommandFrame(M_ERR, []byte(message))
}

// CmdBSY creates an M_BSY frame.
func CmdBSY(message string) *Frame {
	return NewCommandFrame(M_BSY, []byte(message))
}

// CmdEOB creates an M_EOB (end of batch) frame.
func CmdEOB() *Frame {
	return NewCommandFrame(M_EOB, nil)
}

// CmdGOT creates an M_GOT frame acknowledging file receipt.
// Format: "filename size timestamp"
func CmdGOT(filename string, size int64, timestamp int64) *Frame {
	return NewCommandFrame(M_GOT, []byte(fmt.Sprintf("%s %d %d", escapeBinkpName(filename), size, timestamp)))
}

// CmdSKIP creates an M_SKIP frame declining a file non-destructively
// (FTS-1026: the sender must NOT consider it delivered and offers it
// again in a later session). Same argument shape as M_GOT:
// "filename size timestamp".
func CmdSKIP(filename string, size int64, timestamp int64) *Frame {
	return NewCommandFrame(M_SKIP, []byte(fmt.Sprintf("%s %d %d", escapeBinkpName(filename), size, timestamp)))
}

// CmdFILE creates an M_FILE frame announcing a file to send.
// Format: "filename size timestamp offset"
func CmdFILE(filename string, size int64, timestamp int64, offset int64) *Frame {
	return NewCommandFrame(M_FILE, []byte(fmt.Sprintf("%s %d %d %d", escapeBinkpName(filename), size, timestamp, offset)))
}

// CmdGET creates an M_GET frame requesting (re)transmission of a file
// from a given offset. Per FTS-1026 §M_GET the argument shape is
// identical to M_FILE: "filename size timestamp offset".
func CmdGET(filename string, size int64, timestamp int64, offset int64) *Frame {
	return NewCommandFrame(M_GET, []byte(fmt.Sprintf("%s %d %d %d", escapeBinkpName(filename), size, timestamp, offset)))
}

// --- Parsing helpers ---

// ParseNUL parses M_NUL frame data into key and value.
// Format: "KEY value" or just "value".
func ParseNUL(data []byte) (key, value string) {
	s := strings.Trim(string(data), "\x00 ")
	if idx := strings.Index(s, " "); idx != -1 {
		return s[:idx], s[idx+1:]
	}
	return "", s
}

// ParseAddresses parses an M_ADR frame into individual address strings.
func ParseAddresses(data []byte) []string {
	s := strings.ReplaceAll(string(data), "\x00", "")
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return strings.Fields(s)
}

// parseWireInt strictly parses a binkp numeric argument (size / unixtime /
// offset). Unlike fmt.Sscanf("%d", …) — which stops at the first non-digit
// and silently accepts a numeric PREFIX like "10junk" — strconv.ParseInt
// requires the WHOLE field to be a base-10 int64 and reports overflow
// (ErrRange) past math.MaxInt64 so an oversized value is skipped rather than
// wrapped (FTS-1026 lines 512-513). The per-field sign/domain checks (a
// negative size vs. the M_FILE offset -1 NR sentinel) stay with each caller,
// since the allowed range differs by field.
func parseWireInt(field string) (int64, error) {
	return strconv.ParseInt(field, 10, 64)
}

// ErrFILEOverflow marks an M_FILE whose size, time or offset is a
// number too large to hold. FTS-1026 gives the receiver's duty in so
// many words — "skip file if overflow" — so this one parse failure is
// answered with M_SKIP and the session goes on; every other malformed
// M_FILE is still a protocol error.
var ErrFILEOverflow = errors.New("M_FILE number overflows")

// fileFieldError words a bad numeric M_FILE field, marking an overflow
// as ErrFILEOverflow.
func fileFieldError(name, field string, err error) error {
	if errors.Is(err, strconv.ErrRange) && allDigits(field) {
		return fmt.Errorf("%w: %s %q", ErrFILEOverflow, name, clip(field, 40))
	}
	return fmt.Errorf("M_FILE invalid %s: %q", name, clip(field, 40))
}

// allDigits reports whether s is an optionally signed run of ASCII
// digits: strconv reports a range error before it has looked at the
// whole token, so "999…9x" would otherwise pass for an overflow.
func allDigits(s string) bool {
	s = strings.TrimLeft(s, "+-")
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// skipFrameForOverflow builds the M_SKIP that answers an M_FILE whose
// numbers overflowed: the name, size and time exactly as the peer wrote
// them, since they are what it will match the M_SKIP by and we could
// not read them as numbers ourselves.
func skipFrameForOverflow(data []byte) *Frame {
	fields := strings.Fields(string(bytes.TrimRight(data, "\x00")))
	if len(fields) > 3 {
		fields = fields[:3]
	}
	return NewCommandFrame(M_SKIP, []byte(strings.Join(fields, " ")))
}

// ParseGOT parses an M_GOT frame into filename, size, timestamp.
// Format mirrors M_FILE without the offset field.
func ParseGOT(data []byte) (filename string, size, timestamp int64, err error) {
	// Caller-independent guard: the binkp path already strips the
	// FTS-1026 command-argument terminator in ReadFrame, but trim here
	// too so direct/other-transport callers see a canonical field.
	data = bytes.TrimRight(data, "\x00")
	// Split while still escaped (the escaped form has no literal spaces),
	// then unescape only the filename field — FTS-1026 §5 (see ParseFILE).
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return "", 0, 0, fmt.Errorf("M_GOT too few fields: %q", string(data))
	}
	// Cloned: the name outlives the frame (reservations, the ack queue,
	// the published file) and must not pin a frame of up to 32 KiB.
	filename = strings.Clone(unescapeBinkpName(fields[0]))
	if size, err = parseWireInt(fields[1]); err != nil {
		return "", 0, 0, fmt.Errorf("M_GOT invalid size: %q", fields[1])
	}
	if timestamp, err = parseWireInt(fields[2]); err != nil {
		return "", 0, 0, fmt.Errorf("M_GOT invalid timestamp: %q", fields[2])
	}
	// FTS-1026 (line 516): size and unixtime MUST be positive or zero.
	// M_GOT has no offset field, so there is nothing else to police here.
	if size < 0 {
		return "", 0, 0, fmt.Errorf("M_GOT negative size: %q", fields[1])
	}
	if timestamp < 0 {
		return "", 0, 0, fmt.Errorf("M_GOT negative timestamp: %q", fields[2])
	}
	return filename, size, timestamp, nil
}

// ParseFILE parses an M_FILE frame into filename, size, timestamp, offset.
func ParseFILE(data []byte) (filename string, size, timestamp, offset int64, err error) {
	// See ParseGOT: trim the FTS-1026 terminator for caller-independence.
	data = bytes.TrimRight(data, "\x00")
	// Split while still escaped — the escaped form contains no literal
	// spaces, so strings.Fields cannot mis-split a name with a (now-escaped)
	// space — then unescape only the filename field. FTS-1026 §5.
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return "", 0, 0, 0, fmt.Errorf("M_FILE too few fields: %q", string(data))
	}

	// Cloned: the name outlives the frame (reservations, the ack queue,
	// the published file) and must not pin a frame of up to 32 KiB.
	filename = strings.Clone(unescapeBinkpName(fields[0]))

	if size, err = parseWireInt(fields[1]); err != nil {
		return "", 0, 0, 0, fileFieldError("size", fields[1], err)
	}

	if timestamp, err = parseWireInt(fields[2]); err != nil {
		return "", 0, 0, 0, fileFieldError("timestamp", fields[2], err)
	}

	if len(fields) >= 4 {
		if offset, err = parseWireInt(fields[3]); err != nil {
			return "", 0, 0, 0, fileFieldError("offset", fields[3], err)
		}
	}

	// FTS-1026 (line 516): size, unixtime and offset MUST be positive or
	// zero. The sole exception is the FTS-1028 NR sentinel offset -1, which
	// announces "send nothing, await my M_GET". parseWireInt already rejects
	// overflow and trailing garbage; this adds the sign/domain MUST.
	if size < 0 {
		return "", 0, 0, 0, fmt.Errorf("M_FILE negative size: %q", fields[1])
	}
	if timestamp < 0 {
		return "", 0, 0, 0, fmt.Errorf("M_FILE negative timestamp: %q", fields[2])
	}
	if offset < -1 {
		return "", 0, 0, 0, fmt.Errorf("M_FILE invalid offset: %q", fields[3])
	}

	return filename, size, timestamp, offset, nil
}

// ParseGET parses an M_GET frame into filename, size, timestamp, offset.
// FTS-1026 §M_GET specifies the same four arguments as M_FILE, but unlike
// M_FILE the offset is NOT optional — M_GET exists precisely to carry it —
// so a frame with fewer than four fields is rejected rather than defaulted
// to offset 0 (which ParseFILE would do). Send-side resume relies on this
// strictness to never resend a file from a guessed offset.
func ParseGET(data []byte) (filename string, size, timestamp, offset int64, err error) {
	data = bytes.TrimRight(data, "\x00")
	fields := strings.Fields(string(data))
	if len(fields) < 4 {
		return "", 0, 0, 0, fmt.Errorf("M_GET too few fields (need name size time offset): %q", string(data))
	}
	// Cloned: the name outlives the frame (reservations, the ack queue,
	// the published file) and must not pin a frame of up to 32 KiB.
	filename = strings.Clone(unescapeBinkpName(fields[0])) // split-then-unescape, FTS-1026 §5
	if size, err = parseWireInt(fields[1]); err != nil {
		return "", 0, 0, 0, fmt.Errorf("M_GET invalid size: %q", fields[1])
	}
	if timestamp, err = parseWireInt(fields[2]); err != nil {
		return "", 0, 0, 0, fmt.Errorf("M_GET invalid timestamp: %q", fields[2])
	}
	if offset, err = parseWireInt(fields[3]); err != nil {
		return "", 0, 0, 0, fmt.Errorf("M_GET invalid offset: %q", fields[3])
	}
	// FTS-1026 (line 516): size, unixtime and offset MUST be positive or
	// zero. M_GET carries a real resume offset (never the NR -1 sentinel —
	// that only travels on M_FILE), so a negative offset is rejected here.
	if size < 0 {
		return "", 0, 0, 0, fmt.Errorf("M_GET negative size: %q", fields[1])
	}
	if timestamp < 0 {
		return "", 0, 0, 0, fmt.Errorf("M_GET negative timestamp: %q", fields[2])
	}
	if offset < 0 {
		return "", 0, 0, 0, fmt.Errorf("M_GET negative offset: %q", fields[3])
	}
	return filename, size, timestamp, offset, nil
}
