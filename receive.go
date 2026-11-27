package binkp

// The inbound (server) receive path: the ReceiveFiles batch loop, the
// per-file receiver (refuse gates, sink streaming, M_GOT/handoff), and the
// TIC-pairing refuse helpers.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AcceptDecision is a receiver's pre-ACK verdict on an inbound file,
// returned by a SessionConfig.AcceptFile callback BEFORE binkp emits any
// M_GOT / M_SKIP for that file.
//
// Both non-accept values are per-file and NON-FATAL — the session keeps
// processing the batch. There is deliberately no fatal "abort the batch"
// decision: a caller that must abort ends the session instead.
type AcceptDecision int

const (
	// AcceptReceive receives the body and ACKs with M_GOT. This is the
	// behaviour when no callback is configured, so a nil AcceptFile is
	// exactly today's accept-everything receive path.
	AcceptReceive AcceptDecision = iota
	// AcceptSkip does NOT read the body and sends M_GOT, so the peer marks
	// the file delivered and drops it from its outbound ("ack-and-drop").
	// Same wire action the operator refuse-files list already uses.
	AcceptSkip
	// AcceptRefuse does NOT read the body and sends M_SKIP — a binkp
	// "postpone": the peer KEEPS the file for a later session (a
	// non-destructive decline). This is NOT a fatal abort; the batch
	// continues.
	AcceptRefuse
)

// FileInfo is the per-file metadata an AcceptFile callback sees: exactly
// the fields the peer announced in M_FILE, before any body is read.
type FileInfo struct {
	Name      string
	Size      int64
	Timestamp int64
}

// FileTerminal is how an ACCEPTED inbound offer ended — the completion
// half of the AcceptFile decision callback.
// One FileResult call is guaranteed per offer AcceptFile admitted
// (inboundReceive), at the point this package itself knows the outcome;
// a reservation-ledger consumer releases capacity exactly once on it.
type FileTerminal uint8

const (
	// FileCompleted: the body landed and the file was ACKed (including
	// the TIC-refused-after-receive case, where the bytes landed and
	// were then locally dropped — capacity-wise the receive happened).
	FileCompleted FileTerminal = iota
	// FileDeclined: refused non-destructively AFTER acceptance but
	// before any body crossed the wire (sink unavailable, resume not
	// supported) — M_SKIP went out, the peer keeps the file.
	FileDeclined
	// FileFailed: the receive died mid-flight (stream/size/finalize/
	// journal-stage/ACK-write error) or the ACK never reached the wire.
	FileFailed
	// FileAbandoned: the offer ended without a verdict of its own — a
	// reconcileOffset/await-resend hand-off (the peer moved on to a
	// different frame family), a new M_FILE while its body was still
	// incomplete, or session teardown with the file still in flight. Persistent partials keep their bytes for resume.
	FileAbandoned
)

// ReceiveFiles receives all files in the current batch.
// Returns received files and nil error on success.
// The caller should process files after this returns.
func (s *Session) ReceiveFiles() ([]ReceivedFile, error) {
	s.phase = PhaseXfer
	s.batch = 1
	s.armWriteDeadline = true
	// Scoped to this loop: a terminal frame written afterwards (Close,
	// RestartSend's M_ERR) sets its own SHORT deadline and must keep it.
	defer func() { s.armWriteDeadline = false }()
	var files []ReceivedFile

	// We have no files to send, signal EOB immediately
	if err := s.sendEOB(); err != nil {
		return nil, fmt.Errorf("send EOB: %w", err)
	}

	for {
		if s.config.TransferTimeout > 0 {
			_ = s.conn.SetReadDeadline(time.Now().Add(s.config.TransferTimeout))
		}

		frame, err := s.readFrame()
		if err != nil {
			if err == io.EOF {
				break
			}
			return files, fmt.Errorf("read frame: %w", err)
		}

		if !frame.Command {
			// Stray data frame outside file transfer - ignore
			s.logger.Debug("ignoring stray data frame", "size", len(frame.Data))
			continue
		}

		switch frame.Type {
		case M_FILE:
			file, _, err := s.receiveFile(frame)
			if err != nil {
				return files, fmt.Errorf("receive file: %w", err)
			}
			// receiveFile returns a nil file when the inbound file
			// was refused via the operator's refuse-files list (or
			// the paired-TIC drop). We already sent M_GOT and don't
			// want to publish anything downstream.
			if file != nil {
				files = append(files, *file)
			}

		case M_EOB:
			s.eobRecv = true
			s.logger.Debug("received M_EOB")
			// Ensure we sent our EOB too
			if err := s.sendEOB(); err != nil {
				return files, fmt.Errorf("send EOB: %w", err)
			}
			return files, nil

		case M_ERR:
			return files, fmt.Errorf("remote error: %s", string(frame.Data))

		case M_BSY:
			return files, fmt.Errorf("remote busy: %s", string(frame.Data))

		case M_NUL:
			// Info frame during transfer - parse (keeps remoteInfo / peerNR
			// current on a late OPT NR or VER) and log.
			key, value := ParseNUL(frame.Data)
			s.parseNUL(key, value)
			// Redact a late OPT CRAM-MD5 challenge: this raw-value log sits
			// outside the SummarizeFrame path, so apply the same rule here.
			s.logger.Debug("M_NUL during transfer", "key", key, "value", redactNULValue(key, value))

		default:
			s.logger.Debug("ignoring frame during transfer", "type", FrameTypeName(frame.Type))
		}
	}

	return files, nil
}

// inboundDecision is the pre-body verdict for a parsed M_FILE header: receive
// the body, ack-and-drop it (M_GOT, then publish nothing), or decline it
// (M_SKIP, the peer keeps it). Factored out so the legacy receive path and the
// full-duplex coordinator share one decision table.
type inboundDecision int

const (
	inboundReceive inboundDecision = iota // proceed: open sink + stream body
	inboundAckDrop                        // send M_GOT, then publish nothing
	inboundDecline                        // send M_SKIP, the peer retains the file
)

// classifyInboundHeader runs the name-based refuse gates (operator refuse-list,
// then paired-TIC refusal) and the AcceptFile callback for a freshly-parsed
// M_FILE header. It performs NO I/O — the caller emits the M_GOT/M_SKIP implied
// by the returned decision. The reason string tags the control-frame log/err so
// the legacy per-case messages are preserved byte-for-byte. Pure decision logic
// shared by receiveFile and the full-duplex coordinator (which queues the
// implied ack instead of writing it inline). The AcceptFile gate;
// the operator refuse-list keeps priority over AcceptFile.
func (s *Session) classifyInboundHeader(filename string, size, timestamp int64) (inboundDecision, string) {
	// Operator refuse-list: direct filename match — "drop on the floor."
	if pattern, ok := s.matchRefused(filename); ok {
		s.logger.Info("refusing inbound file (matched pattern)",
			"name", filename, "size", size,
			"pattern", pattern,
			"remote", strings.Join(s.remoteInfo.Addresses, ","))
		return inboundAckDrop, "refuse"
	}

	// Paired-TIC: a previous TIC announced this filename as the payload of a
	// refused distribution (the payload-after-TIC ordering).
	if s.refusedPayloadsThisSession != nil {
		if _, hit := s.refusedPayloadsThisSession[strings.ToLower(filename)]; hit {
			s.logger.Info("refusing inbound payload (paired with refused TIC)",
				"name", filename, "size", size,
				"remote", strings.Join(s.remoteInfo.Addresses, ","))
			return inboundAckDrop, "refuse paired payload"
		}
	}

	// Receiver decision callback. Nil callback = accept everything.
	if s.config.AcceptFile != nil {
		switch d := s.config.AcceptFile(FileInfo{Name: filename, Size: size, Timestamp: timestamp}); d {
		case AcceptReceive:
			return inboundReceive, ""
		case AcceptSkip:
			s.logger.Info("inbound file ack-and-dropped by AcceptFile callback",
				"name", filename, "size", size,
				"remote", strings.Join(s.remoteInfo.Addresses, ","))
			return inboundAckDrop, "accept-skip"
		case AcceptRefuse:
			s.logger.Info("inbound file declined by AcceptFile callback",
				"name", filename, "size", size,
				"remote", strings.Join(s.remoteInfo.Addresses, ","))
			return inboundDecline, "accept-refuse"
		default:
			// An unknown decision MUST NOT silently fall into the receive path.
			// Treat it as accept (the safe, lossless default) but log loudly so
			// a miswired callback is visible.
			s.logger.Warn("AcceptFile returned unknown decision; receiving anyway",
				"name", filename, "decision", int(d))
			return inboundReceive, ""
		}
	}

	return inboundReceive, ""
}

// receiveFile handles one inbound M_FILE. The middle return value,
// consumedBody, reports whether a full file body was actually streamed off
// the wire this call (true for a real receive — including a TIC whose body
// we received then dropped — false for the header-only paths: a name-based
// refuse, a pre-ACK AcceptSkip/AcceptRefuse, a resume-not-supported skip, or
// a reconcileOffset hand-off, or a body cut short by the peer's next
// M_FILE). A caller that bounds a wait on "real forward progress" MUST gate
// on consumedBody, not on being called: otherwise a peer flooding
// skippable/refusable M_FILE headers — each cheap, no body — would reset the
// deadline forever.
func (s *Session) receiveFile(fileFrame *Frame) (rf *ReceivedFile, consumedBody bool, err error) {
	filename, size, timestamp, offset, err := ParseFILE(fileFrame.Data)
	if errors.Is(err, ErrFILEOverflow) {
		// FTS-1026: "skip file if overflow".
		s.logger.Warn("declining a file whose M_FILE numbers overflow", "error", err)
		s.inboundOfferSeen = true
		if lerr := s.countInboundOffer(); lerr != nil {
			s.endForTooManyFiles()
			return nil, false, lerr
		}
		if werr := s.writeFrame(skipFrameForOverflow(fileFrame.Data)); werr != nil {
			return nil, false, fmt.Errorf("send M_SKIP (overflow): %w", werr)
		}
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}

	// Latch the offer BEFORE any accept/refuse verdict: the peer's
	// empty-batch heuristic counts the M_FILE command itself,
	// so a refused, declined or abandoned offer obliges the closing
	// courtesy batch exactly as a received one does. All four terminals
	// flow from here.
	s.inboundOfferSeen = true
	if lerr := s.countInboundOffer(); lerr != nil {
		s.logger.Warn("ending the session: the peer offered more files than one session takes",
			"limit", s.maxInboundFiles, "remote", strings.Join(s.remoteInfo.Addresses, ","))
		s.endForTooManyFiles()
		return nil, false, lerr
	}

	s.logger.Info("receiving file", "name", filename, "size", size, "offset", offset)

	// Pre-body header gates (operator refuse-list / paired-TIC refusal /
	// AcceptFile callback) run BEFORE any partial is opened, so a refused or
	// declined file is acked/skipped without spooling bytes to disk. The
	// decision table is factored into classifyInboundHeader so the
	// full-duplex coordinator shares it exactly; the verdict implies the
	// control frame emitted here (the reason tag preserves the per-case
	// log/err text). None of these branches consume a body (consumedBody
	// stays false) — they are header-only.
	switch decision, reason := s.classifyInboundHeader(filename, size, timestamp); decision {
	case inboundAckDrop:
		// M_GOT so the peer commits the file from its outbound, but we publish
		// nothing downstream. Stray DATA frames already in flight at the moment
		// of our M_GOT are caught by the outer loop's `if !frame.Command` arm.
		if err := s.writeFrame(CmdGOT(filename, size, timestamp)); err != nil {
			return nil, false, fmt.Errorf("send M_GOT (%s): %w", reason, err)
		}
		return nil, false, nil
	case inboundDecline:
		// non-destructive decline: M_SKIP, the peer keeps the file for a later
		// session.
		if err := s.writeFrame(CmdSKIP(filename, size, timestamp)); err != nil {
			return nil, false, fmt.Errorf("send M_SKIP (%s): %w", reason, err)
		}
		return nil, false, nil
	}
	// inboundReceive: fall through to openSink + body assembly below.
	// From here the offer counts as ACCEPTED: every return path below
	// fires exactly one FileResult (completion pairing).

	// Acquire the receive sink: a persistent partial (enabling cross-
	// session resume) when a PartialStore is wired AND the peer resolved
	// to a stable key, a disk-backed temp sink when a spool dir bounds
	// receive memory, else an in-RAM buffer.
	sink, have, persistent, err := s.openSink(filename, size, timestamp)
	if err != nil {
		// A configured spool dir could not back the sink. We must NOT buffer the
		// file whole in RAM, so decline it non-destructively (M_SKIP, the peer
		// keeps it for a later session) and abort — mirroring the resume-not-
		// supported path. No body has crossed the wire yet (consumedBody false).
		s.logger.Warn("receive sink unavailable; declining file before ACK",
			"name", filename, "size", size, "error", err)
		s.fileResult(filename, size, timestamp, FileDeclined)
		if werr := s.writeFrame(CmdSKIP(filename, size, timestamp)); werr != nil {
			return nil, false, fmt.Errorf("send M_SKIP (sink unavailable): %w", werr)
		}
		return nil, false, fmt.Errorf("receive sink unavailable: %w", err)
	}
	// Idempotent; a no-op after Finalize. On an error or hand-off return
	// this releases the lock but a persistent partial KEEPS its bytes on
	// disk for the next session to resume.
	defer sink.Close()

	// No-store path preserves today's behaviour for a positive offset: a
	// real resume request we cannot satisfy without a partial → non-
	// destructive skip. (offset == -1 still flows to reconcileOffset, which
	// answers M_GET(0) — the binkp/1.1 NR conformance path.)
	if !persistent && offset > 0 {
		s.logger.Warn("file resume not supported without partial store, skipping", "name", filename)
		s.fileResult(filename, size, timestamp, FileDeclined)
		if err := s.writeFrame(CmdSKIP(filename, size, timestamp)); err != nil {
			return nil, false, fmt.Errorf("send M_SKIP: %w", err)
		}
		return nil, false, fmt.Errorf("file resume not supported")
	}

	// Reconcile the announced offset against the bytes we already hold,
	// negotiating with M_GET when they differ. Returns the byte offset to
	// stream from, or sinkHandoff when a frame was parked for the outer
	// loop (in which case no file is received here).
	recvFrom, err := s.reconcileOffset(filename, size, timestamp, offset, have, sink)
	if err != nil {
		s.fileResult(filename, size, timestamp, FileFailed)
		return nil, false, err
	}
	if recvFrom == sinkHandoff {
		// The peer moved on (matching/foreign M_SKIP, M_GOT, M_EOB, or an
		// M_GET reset parked a frame for the outer loop) — the offer ends
		// without a verdict of its own; a persistent partial keeps its
		// bytes for the next session.
		s.fileResult(filename, size, timestamp, FileAbandoned)
		return nil, false, nil
	}

	// Stream the body into the sink from recvFrom to size (no whole-file
	// RAM buffer — each data frame is written straight through), with the
	// size check folded in so we never finalize a wrong-sized file. From
	// here on a full body has crossed the wire: consumedBody is true on
	// every return, success or not (a flooding peer cannot reach here
	// cheaply — it had to send the whole file).
	if err := s.streamFileBody(sink, recvFrom, size, filename); err != nil {
		if errors.Is(err, errBodyInterrupted) {
			// The peer started another file before this one was whole.
			// Nothing is acknowledged or published; a persistent partial
			// keeps its bytes for a later resume, and the parked M_FILE
			// goes to the outer loop. Not a full body: consumedBody false.
			s.logger.Info("inbound file interrupted by a new M_FILE; abandoning it",
				"name", filename, "size", size)
			s.fileResult(filename, size, timestamp, FileAbandoned)
			return nil, false, nil
		}
		s.fileResult(filename, size, timestamp, FileFailed)
		return nil, true, err
	}

	// Finalize hands the file off as either bytes (in-RAM sink) or a path
	// (persistent sink renamed it without reading). Exactly one is set.
	data, path, ferr := sink.Finalize()
	if ferr != nil {
		s.fileResult(filename, size, timestamp, FileFailed)
		return nil, true, fmt.Errorf("finalize received file %q: %w", filename, ferr)
	}

	// Durably stage a message-toss file (PKT/bundle) into the receive journal
	// BEFORE M_GOT, so a crash between the ACK and message storage can replay
	// it locally — the peer drops the file from its outbound on M_GOT and will
	// not resend. A staging failure is fatal here: we must NOT ACK a file we
	// could not make durable, so we abort (the peer keeps it). For file echoes
	// / a disabled journal the sink no-ops and data/path pass through unchanged.
	data, path, jerr := s.stageReceivedFile(filename, size, timestamp, data, path)
	if jerr != nil {
		removeHandoff(path) // aborting before ACK — don't orphan our partial
		s.fileResult(filename, size, timestamp, FileFailed)
		return nil, true, fmt.Errorf("journal stage %q: %w", filename, jerr)
	}

	// Acknowledge receipt (we've fully consumed the file; M_GOT
	// commits it from the peer's outbound). For a TIC whose payload
	// the operator wants refused, we still send M_GOT — the TIC body
	// is already on the wire, the only question is whether we
	// publish, and not-ACK-ing here would make the peer reoffer the
	// TIC on the next session (the same wedge in a new shape).
	if err := s.writeFrame(CmdGOT(filename, size, timestamp)); err != nil {
		removeHandoff(path) // ACK failed; the peer will resend — don't orphan our copy
		s.fileResult(filename, size, timestamp, FileFailed)
		return nil, true, fmt.Errorf("send M_GOT: %w", err)
	}

	// TIC-aware pairing. After ACKing the TIC,
	// peek at its `File:` field. If the operator's refuse list
	// targets the referenced payload, drop the TIC (don't publish)
	// AND remember both the 8.3 File and any LFile name so the next
	// M_FILE for the payload is refused regardless of which form the
	// peer sends it under. A TIC handed off as a path is tiny — read it
	// back to inspect; on refuse, remove the handoff (we won't publish it).
	if isTICName(filename) {
		if matched, names, hit := s.matchReceivedTIC(data, path); hit {
			s.logger.Info("refusing inbound TIC (referenced payload matches refuse pattern)",
				"name", filename, "size", size,
				"payload", matched,
				"remote", strings.Join(s.remoteInfo.Addresses, ","))
			for _, n := range names {
				s.rememberRefusedPayload(n)
			}
			removeHandoff(path)
			// Body WAS consumed (real progress) even though we drop it —
			// capacity-wise the receive happened, so this is Completed.
			s.fileResult(filename, size, timestamp, FileCompleted)
			return nil, true, nil
		}
	}

	s.logger.Info("file received", "name", filename, "size", size)
	s.fileResult(filename, size, timestamp, FileCompleted)

	return &ReceivedFile{
		Name:      filename,
		Data:      data,
		Path:      path,
		Size:      size,
		Timestamp: timestamp,
	}, true, nil
}

// streamFileBody reads data frames into sink from recvFrom up to size,
// writing each through without buffering the whole file. Mid-stream
// command frames are handled in place: M_NUL keeps session state current
// (a late OPT NR / VER), M_ERR and M_BSY abort, a new M_FILE is parked
// for the outer loop (errBodyInterrupted), anything else is logged and
// skipped. It returns nil only when exactly size bytes were written —
// the size check is folded in here, BEFORE the caller finalizes, so a
// wrong-sized file is never renamed into place.
func (s *Session) streamFileBody(sink PartialWriter, recvFrom, size int64, filename string) error {
	written := recvFrom
	for written < size {
		if s.config.TransferTimeout > 0 {
			_ = s.conn.SetReadDeadline(time.Now().Add(s.config.TransferTimeout))
		}

		frame, err := s.readFrame()
		if err != nil {
			return fmt.Errorf("read file data: %w", err)
		}

		if frame.Command {
			switch frame.Type {
			case M_NUL:
				key, value := ParseNUL(frame.Data)
				s.parseNUL(key, value)
				continue
			case M_ERR:
				return fmt.Errorf("remote error during transfer: %s", string(frame.Data))
			case M_BSY:
				// FTS-1026: M_BSY may arrive at any time, including mid-file.
				// Recognise it as a clean busy-abort (same shape as the
				// top-level ReceiveFiles handler) rather than logging noise
				// and blocking on the next read until timeout.
				return fmt.Errorf("remote busy during transfer: %s", string(frame.Data))
			case M_FILE:
				// FTS-1026 Table 4: a new M_FILE ends the receive in
				// progress. Skipping it here would append the NEXT file's
				// data to this one and acknowledge the splice as this file.
				s.pending = frame
				return errBodyInterrupted
			default:
				s.logger.Warn("unexpected command during file transfer",
					"type", FrameTypeName(frame.Type), "file", filename)
				continue
			}
		}

		n, werr := sink.Write(frame.Data)
		if werr != nil {
			return fmt.Errorf("write file data: %w", werr)
		}
		written += int64(n)
		s.fileProgress(true, int64(n))
	}

	// Size check on the streamed byte count, BEFORE handoff, so we never
	// rename a wrong-sized file into place.
	if written != size {
		return fmt.Errorf("file size mismatch: got %d, expected %d", written, size)
	}
	return nil
}

// errBodyInterrupted is streamFileBody's verdict for a body cut short by
// the peer's next M_FILE, which it has parked in s.pending.
var errBodyInterrupted = errors.New("binkp: file body interrupted by a new M_FILE")

// removeHandoff deletes a persistent-sink handoff file (a no-op for the
// empty path of an in-RAM receive). Used on paths where receiveFile will
// not publish the file, so the renamed .done is not orphaned.
func removeHandoff(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}

// fileResult fires the SessionConfig.FileResult completion hook.
// nil-safe; callers guarantee exactly one call per accepted offer.
func (s *Session) fileResult(name string, size, timestamp int64, t FileTerminal) {
	// GuardFeed pairing chokepoint: every accepted inbound file's terminal
	// flows through here exactly once (the FileResult contract), so the
	// guard decrement for a counted (non-resumable) receive pairs here —
	// declined offers were never counted and never decrement.
	s.guardDecIfCounted(name, size, timestamp)
	if s.config.FileResult != nil {
		s.config.FileResult(FileInfo{Name: name, Size: size, Timestamp: timestamp}, t)
	}
}

// guardCountSink records an accepted inbound file whose sink resolved
// NON-persistent into the GuardFeed (a wall-clock abort would
// restart it at offset 0 on retry). Called where the in-flight file
// state is created, with openSink's persistent verdict — the only place
// the lock-contention fallback is visible. Resumable sinks are not
// counted. No-op without a GuardFeed.
func (s *Session) guardCountSink(name string, size, timestamp int64, persistent bool) {
	if s.config.GuardFeed == nil || persistent {
		return
	}
	key := guardKey(name, size, timestamp)
	s.guardMu.Lock()
	if s.guardCounted == nil {
		s.guardCounted = make(map[string]struct{})
	}
	if _, dup := s.guardCounted[key]; dup {
		s.guardMu.Unlock()
		return
	}
	s.guardCounted[key] = struct{}{}
	s.guardMu.Unlock()
	s.config.GuardFeed.IncNonResumable()
}

// guardDecIfCounted consumes a counted file's guard increment exactly
// once at its terminal. Safe for uncounted keys (declined offers).
func (s *Session) guardDecIfCounted(name string, size, timestamp int64) {
	if s.config.GuardFeed == nil {
		return
	}
	key := guardKey(name, size, timestamp)
	s.guardMu.Lock()
	_, counted := s.guardCounted[key]
	if counted {
		delete(s.guardCounted, key)
	}
	s.guardMu.Unlock()
	if counted {
		s.config.GuardFeed.DecNonResumable()
	}
}

func guardKey(name string, size, timestamp int64) string {
	return fmt.Sprintf("%s|%d|%d", name, size, timestamp)
}

// fileProgress fires the SessionConfig.FileProgress byte-delta hook.
// nil-safe; zero/negative deltas are dropped.
func (s *Session) fileProgress(rx bool, delta int64) {
	if s.config.FileProgress != nil && delta > 0 {
		s.config.FileProgress(rx, delta)
	}
}

// partialTakeoverWait bounds how long a new session waits for an earlier
// one to release a partial it was told to give up. Ending that session is
// a past read deadline (its teardown then closes the sink), so this is
// normally milliseconds; on expiry the receive starts from 0 as before.
const partialTakeoverWait = 5 * time.Second

// endForTakeover ends this session because a newer session of the same
// peer took over a partial it held: a deadline in the past unblocks the
// parked read exactly as teardown does, and teardown releases the sink.
// Safe from another goroutine (net.Conn deadlines are).
func (s *Session) endForTakeover(name string) {
	s.logger.Warn("ending this session: a newer session of the same peer took over its partial receive",
		"name", name, "peer", s.peerKey)
	_ = s.conn.SetDeadline(time.Now().Add(-time.Second))
}

// openSink returns the receive sink for one inbound file. It prefers a
// persistent partial — enabling cross-session resume — when a PartialStore
// is configured AND the peer resolved to a stable key (SetPeerKey).
// Otherwise, or if the store cannot open the key (e.g. it is locked by a
// concurrent session), it returns a sink with have == 0 and persistent ==
// false (the pre-resume behaviour): a disk-backed temp sink when a spool dir
// is configured, else the in-RAM buffer.
//
// When a ReceiveSpoolDir IS configured but the disk-backed sink cannot be
// created, openSink returns a non-nil err and a nil sink — it does NOT fall
// back to the in-RAM buffer. Doing so would reopen the bounded-memory hole
// under exactly the disk-spool-failure case: a large anonymous/raw PKT would
// still be buffered whole in RAM. The caller must decline the file (M_SKIP)
// before any ACK so the peer keeps it for a later session. RAM is used only
// when no spool dir is configured at all (pipe mode / tests, small files).
func (s *Session) openSink(name string, size, timestamp int64) (sink PartialWriter, have int64, persistent bool, err error) {
	if s.config.PartialStore != nil && s.peerKey != "" {
		key := PartialKey{Peer: s.peerKey, Name: name, Size: size, Time: timestamp}
		w, h, perr := s.config.PartialStore.Open(key)
		if perr != nil {
			// The key is held. When the holder is an earlier session of
			// this same authenticated peer in this process, the peer has
			// given up on it (it would not re-offer the file otherwise):
			// end that session and take the partial over, so the receive
			// resumes instead of restarting from 0 (PartialPreempter).
			if pre, ok := s.config.PartialStore.(PartialPreempter); ok &&
				pre.Preempt(key, partialTakeoverWait) {
				s.logger.Info("took over a partial receive from an earlier session of this peer",
					"name", name, "peer", s.peerKey)
				w, h, perr = s.config.PartialStore.Open(key)
			}
		}
		if perr == nil {
			if p, ok := w.(PartialPreemptible); ok {
				p.OnPreempt(func() { s.endForTakeover(name) })
			}
			if h > 0 {
				s.logger.Info("resuming partial receive",
					"name", name, "have", h, "size", size, "peer", s.peerKey)
			}
			return w, h, true, nil
		}
		s.logger.Warn("partial store unavailable, receiving without resume",
			"name", name, "error", perr)
	}
	// No persistent partial applies (anonymous/unkeyed peer, or the store could
	// not open the key). Prefer a disk-backed temp sink when a spool dir is
	// configured — it bounds receive memory for EVERY peer.
	if s.config.ReceiveSpoolDir != "" {
		fs, ferr := newFileSink(s.config.ReceiveSpoolDir)
		if ferr != nil {
			// Abort rather than buffer in RAM: the whole point of the spool dir
			// is to bound receive memory, so a failure here must NOT degrade to
			// an unbounded in-RAM receive.
			return nil, 0, false, fmt.Errorf("disk receive sink unavailable (dir %q): %w", s.config.ReceiveSpoolDir, ferr)
		}
		return fs, 0, false, nil
	}
	// No spool dir configured: the in-RAM fallback is intentional (pipe mode /
	// tests / small receives), not a disk-failure degradation.
	return &ramSink{}, 0, false, nil
}

// isTICName reports whether name has the case-insensitive ".tic"
// suffix of a file-echo control file. Used to gate the
// post-receive TIC pairing check so we don't try to parse arbitrary
// binary blobs.
//
// White space around the name is not part of it: the name is trimmed
// before the file is staged, so `X.TIC ` on the wire IS a TIC on disk
// and must be one here, or the rules keyed on the name are a space
// away from not applying.
func isTICName(name string) bool {
	// EqualFold on the extension, as the file-echo pipeline tests it:
	// ToLower would also fold a dotted capital I into this suffix.
	return strings.EqualFold(filepath.Ext(strings.TrimSpace(name)), ".tic")
}

// matchReceivedTIC runs matchTICPayload over a TIC just received:
// from memory, or — handed off as a path — as a stream from its file.
// It is never loaded whole: the name is all that makes a file a TIC, so
// whoever sent it chose its size.
func (s *Session) matchReceivedTIC(data []byte, path string) (matched string, names []string, ok bool) {
	if data != nil || path == "" {
		return s.matchTICPayload(bytes.NewReader(data))
	}
	if len(s.refuseFiles) == 0 || s.refuseMatcher.TICPayloadNames == nil {
		return "", nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", nil, false
	}
	defer f.Close()
	return s.matchTICPayload(f)
}

// matchTICPayload asks the caller's RefuseMatcher.TICPayloadNames which
// payload a TIC body references (its File / LFile fields) and reports
// whether one matches the session's refuse list.
//
// Returns:
//   - matched: the payload name that matched the pattern (lowercased,
//     for the log line)
//   - names: all candidate filenames to remember in the pairing map.
//     This is BOTH File and LFile when either matched — the payload
//     may arrive under either form, so the map needs both to catch
//     the M_FILE that follows
//   - ok: false (with empty matched / names) on parse failure or no
//     match. TIC pairing is best-effort, not a correctness gate.
func (s *Session) matchTICPayload(body io.Reader) (matched string, names []string, ok bool) {
	if len(s.refuseFiles) == 0 {
		return "", nil, false
	}
	if s.refuseMatcher.TICPayloadNames == nil {
		return "", nil, false
	}
	candidates := s.refuseMatcher.TICPayloadNames(body)
	for _, c := range candidates {
		if _, hit := s.matchRefused(c); hit {
			// Match found: return all candidates so the caller can
			// pre-register both for the post-TIC payload arrival.
			return strings.ToLower(c), candidates, true
		}
	}
	return "", nil, false
}

// rememberRefusedPayload records a payload filename so the next
// M_FILE that announces it gets refused before its body is read.
// Case-insensitive on storage: filenames are compared as
// strings.ToLower in receiveFile's per-file check.
func (s *Session) rememberRefusedPayload(name string) {
	if s.refusedPayloadsThisSession == nil {
		s.refusedPayloadsThisSession = make(map[string]struct{}, 4)
	}
	s.refusedPayloadsThisSession[strings.ToLower(name)] = struct{}{}
}

// matchRefused reports the refuse pattern name matches, if any. No
// patterns means no refusal — and no matcher to call.
func (s *Session) matchRefused(name string) (pattern string, ok bool) {
	if len(s.refuseFiles) == 0 || s.refuseMatcher.Match == nil {
		return "", false
	}
	return s.refuseMatcher.Match(s.refuseFiles, name)
}
