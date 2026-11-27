package binkp

// Frame observability: a single, central seam
// through which every complete decoded frame — in either direction —
// can be observed, so a binkp session is fully debuggable from logs
// alone. Default behaviour is unchanged: a nil SessionConfig.FrameObserver
// disables tracing entirely and costs one nil-check per frame.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// FrameDirection identifies which way a frame crossed the wire.
type FrameDirection uint8

const (
	DirIn  FrameDirection = iota // received from the remote
	DirOut                       // sent to the remote
)

// String returns "in" or "out".
func (d FrameDirection) String() string {
	if d == DirOut {
		return "out"
	}
	return "in"
}

// SessionPhase identifies which part of the binkp lifecycle a frame
// belongs to, for log correlation. It tracks the coarse state machine:
// handshake → xfer → (drain ↔ xfer on binkp/1.1 batch restart).
type SessionPhase uint8

const (
	PhaseHandshake SessionPhase = iota // address and password exchange, up to M_OK
	PhaseXfer                          // a file batch in progress
	PhaseDrain                         // after a batch's M_EOBs, before a restart or close
)

// String returns the phase name as it appears in a trace.
func (p SessionPhase) String() string {
	switch p {
	case PhaseHandshake:
		return "handshake"
	case PhaseXfer:
		return "xfer"
	case PhaseDrain:
		return "drain"
	default:
		return "?"
	}
}

// TraceEvent is the per-frame record handed to a FrameObserver. It is a
// snapshot: the observer must not retain or mutate Frame past the call.
//
// Byte counters are FULL WIRE bytes (2-byte header + the command-type
// byte for command frames + payload), cumulative over the session and
// INCLUSIVE of this frame. They are deliberately a different quantity
// from payload-byte counts; see frameWireSize.
type TraceEvent struct {
	SessionID string
	Dir       FrameDirection
	Phase     SessionPhase
	Frame     *Frame // read-only; valid only for the duration of the call
	Summary   string // redacted, human-safe one-liner (passwords/challenges hidden)
	WireBytes int    // full wire size of THIS frame
	BytesIn   int64  // cumulative wire bytes received this session
	BytesOut  int64  // cumulative wire bytes sent this session
	Batch     int    // current batch number (0 during handshake)
	// FromPending is true when this RX event re-surfaces a frame that an
	// inner receive read ahead and parked in the single-slot pushback
	// (s.pending) for an outer loop. Its WireBytes were already counted
	// at the original wire read, so a FromPending event does NOT add to
	// the cumulative counters — it records the dispatch, not a new read.
	FromPending bool
}

// FrameObserver is invoked once per complete decoded frame, synchronously
// on the session goroutine. Keep it cheap and non-blocking; it sits on the
// hot path of every transfer. A nil observer means no tracing.
type FrameObserver func(TraceEvent)

// trace fires the configured FrameObserver for one frame, if any.
// wireBytes is the TRUE on-wire size of this frame (the caller passes the
// pre-normalization length on RX; frameWireSize is exact on TX). The
// counters in the event are the post-update cumulative totals; a
// FromPending re-dispatch reports the same totals (no new wire bytes) and
// a best-effort normalized WireBytes, since the raw size is not retained.
func (s *Session) trace(dir FrameDirection, f *Frame, wireBytes int, fromPending bool) {
	if s.config.FrameObserver == nil {
		return
	}
	s.config.FrameObserver(TraceEvent{
		SessionID:   s.id,
		Dir:         dir,
		Phase:       s.phase,
		Frame:       f,
		Summary:     SummarizeFrame(f),
		WireBytes:   wireBytes,
		BytesIn:     s.bytesIn,
		BytesOut:    s.bytesOut,
		Batch:       s.batch,
		FromPending: fromPending,
	})
}

// Status returns a point-in-time snapshot of the session's negotiated
// state and byte totals, for a single structured completion log line.
// Call it after the transfer; it is not safe to read concurrently with
// in-flight frame I/O.
func (s *Session) Status() Status {
	var dur time.Duration
	if !s.startedAt.IsZero() {
		dur = time.Since(s.startedAt)
	}
	return Status{
		SessionID:    s.id,
		RemoteMajor:  s.remoteMajor,
		RemoteMinor:  s.remoteMinor,
		PeerNR:       s.peerNR,
		StrongAuth:   s.strongAuth,
		Batch:        s.batch,
		EOBSent:      s.eobSent,
		EOBRecv:      s.eobRecv,
		BytesIn:      s.bytesIn,
		BytesOut:     s.bytesOut,
		Duration:     dur,
		RemoteAddrs:  s.remoteInfo.Addresses,
		PeerSoftware: s.remoteInfo.Version,
	}
}

// Status is a point-in-time snapshot of a session's negotiated state and
// byte totals, suitable for a single structured log line at completion.
// Read it after Handshake/transfer; the fields are not concurrency-safe
// with in-flight frame I/O.
type Status struct {
	SessionID    string
	RemoteMajor  int
	RemoteMinor  int
	PeerNR       bool
	StrongAuth   bool
	Batch        int
	EOBSent      bool
	EOBRecv      bool
	BytesIn      int64         // cumulative wire bytes received
	BytesOut     int64         // cumulative wire bytes sent
	Duration     time.Duration // wall time since NewSession (the byte-count window)
	RemoteAddrs  []string
	PeerSoftware string
}

// frameWireSize returns the number of bytes a frame occupies on the wire:
// the 2-byte length header, plus (for command frames) the 1-byte command
// type, plus the payload. Mirrors WriteFrame/ReadFrame exactly so inbound
// (counted on read) and outbound (counted on write) use one definition.
func frameWireSize(f *Frame) int {
	n := 2 + len(f.Data) // header + payload
	if f.Command {
		n++ // command-type byte
	}
	return n
}

// SummarizeFrame renders a frame as a short, log-safe string with secrets
// redacted: M_PWD payloads are never shown, and a CRAM challenge inside an
// M_NUL OPT (any FTS-1027 "CRAM-<lsthf>-<hex>" form) is replaced with a
// placeholder. Everything else (addresses, file names/sizes/offsets, system
// info) is operationally useful and shown.
func SummarizeFrame(f *Frame) string {
	if f == nil {
		return "<nil>"
	}
	if !f.Command {
		return fmt.Sprintf("DATA[%d]", len(f.Data))
	}
	name := FrameTypeName(f.Type)
	switch f.Type {
	case M_PWD:
		// Never log the password / digest, even at DEBUG. logAuthMismatch
		// is the separate, explicit opt-in for plaintext auth diagnostics.
		return name + " <redacted>"
	case M_NUL:
		key, value := ParseNUL(f.Data)
		value = redactNULValue(key, value)
		if key == "" {
			return strings.TrimSpace(name + " " + value)
		}
		return name + " " + key + " " + value
	case M_FILE, M_GET:
		if fn, sz, _, off, err := ParseFILE(f.Data); err == nil {
			return fmt.Sprintf("%s %s size=%d off=%d", name, fn, sz, off)
		}
	case M_GOT, M_SKIP:
		if fn, sz, _, err := ParseGOT(f.Data); err == nil {
			return fmt.Sprintf("%s %s size=%d", name, fn, sz)
		}
	case M_ADR:
		return name + " " + strings.TrimSpace(string(f.Data))
	case M_ERR, M_BSY:
		return name + " " + strings.TrimSpace(string(f.Data))
	}
	if len(f.Data) == 0 {
		return name
	}
	return fmt.Sprintf("%s [%d bytes]", name, len(f.Data))
}

// redactNULValue returns an M_NUL value safe to log: a CRAM challenge inside
// an OPT is replaced with a placeholder; everything else passes through. Use
// it anywhere a raw parsed (key, value) would otherwise be logged outside the
// SummarizeFrame path.
func redactNULValue(key, value string) string {
	if strings.EqualFold(key, "OPT") {
		return redactCRAMChallenge(value)
	}
	return value
}

// redactCRAMChallenge replaces the hex challenge in any FTS-1027
// "CRAM-<lsthf>-<hex>" token of a space-separated OPT value with a
// placeholder, leaving the algorithm-list prefix and the rest of the option
// string intact. Both the bare "CRAM-MD5-<hex>" and the lsthf-list
// "CRAM-SHA1/MD5-<hex>" forms are redacted: split off the challenge on
// the FINAL '-' (the challenge is hex, algorithm names have no '-'), mirroring
// extractCRAMChallenge. A token with no challenge segment (e.g. a bare
// "CRAM-MD5") is left untouched.
func redactCRAMChallenge(optValue string) string {
	fields := strings.Fields(optValue)
	changed := false
	for i, tok := range fields {
		if !strings.HasPrefix(strings.ToUpper(tok), "CRAM-") {
			continue
		}
		rest := tok[len("CRAM-"):]
		dash := strings.LastIndex(rest, "-")
		if dash < 0 {
			continue // no challenge segment to redact
		}
		// Keep everything up to and including the final dash (preserving the
		// original token's case), replace the hex challenge.
		fields[i] = tok[:len("CRAM-")+dash+1] + "<redacted>"
		changed = true
	}
	if !changed {
		return optValue
	}
	return strings.Join(fields, " ")
}

// NewSlogFrameObserver returns a FrameObserver that emits one DEBUG line
// per frame through logger, with passwords and CRAM challenges redacted.
// It never logs a raw M_PWD or challenge. A nil
// logger falls back to slog.Default().
func NewSlogFrameObserver(logger *slog.Logger) FrameObserver {
	if logger == nil {
		logger = slog.Default()
	}
	return func(ev TraceEvent) {
		logger.Debug("binkp frame",
			"sid", ev.SessionID,
			"dir", ev.Dir.String(),
			"phase", ev.Phase.String(),
			"frame", ev.Summary,
			"wire", ev.WireBytes,
			"in", ev.BytesIn,
			"out", ev.BytesOut,
			"batch", ev.Batch,
			"pending", ev.FromPending,
		)
	}
}

// newSessionID returns a short random hex id used to correlate every
// TraceEvent and the completion Status line for one session. Uniqueness,
// not unpredictability, is the goal; a crypto/rand failure degrades to a
// fixed sentinel rather than aborting session construction.
func newSessionID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b[:])
}
