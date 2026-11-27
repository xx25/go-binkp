package binkp

// The outbound (client) transfer entry points: ExchangeFiles and
// RestartSend, plus the local-error helpers (maybeSendLocalError / remoteEnded)
// and sendEOB. The actual file exchange is the full-duplex engine in duplex.go —
// the legacy half-duplex body was removed that lived here, so
// exchangeFilesFrom is now a thin wrapper onto exchangeDuplex.

import (
	"errors"
	"fmt"
	"io"
	"time"
)

// FileToSend describes one file offered to the remote during a client session.
type FileToSend struct {
	Name  string
	Data  []byte
	Mtime time.Time

	// Streamed source: when Open is non-nil the file
	// is read in chunks from what it returns — a spool bundle, a file-echo
	// snapshot — and Data is ignored; Size is then the byte count on the
	// wire. Open is called once per send position reset (first chunk, a
	// resume, a re-send after M_SKIP) and the returned source is closed by
	// the session when it moves to the next file or ends. nil Open ⇒ the
	// inline Data, as before.
	Size int64
	Open func() (io.ReadSeekCloser, error)
}

// Len is the file's size on the wire: Size for a streamed file, the
// inline length otherwise.
func (f FileToSend) Len() int64 {
	if f.Open != nil {
		return f.Size
	}
	return int64(len(f.Data))
}

// remoteEndedError marks an error that originated from a peer-sent termination
// — a received M_ERR or M_BSY, or the peer closing with files undelivered.
// maybeSendLocalError suppresses our own M_ERR for these: the peer already
// ended its side of the session, so echoing M_ERR back is just noise
// (FTS-1026 §6.3). The wrapped error's text is unchanged, so
// callers that match on err.Error() are unaffected.
type remoteEndedError struct{ err error }

func (e *remoteEndedError) Error() string { return e.err.Error() }
func (e *remoteEndedError) Unwrap() error { return e.err }

// remoteEnded builds a remote-origin termination error (see remoteEndedError).
func remoteEnded(format string, a ...any) error {
	return &remoteEndedError{fmt.Errorf(format, a...)}
}

// isRemoteEnded reports whether err (anywhere in its wrap chain) is a
// remote-origin termination.
func isRemoteEnded(err error) bool {
	var r *remoteEndedError
	return errors.As(err, &r)
}

// maybeSendLocalError emits an explicit M_ERR for a LOCAL transfer failure (a
// write error, an M_GOT timeout, a protocol violation) before the deferred
// Close() would otherwise send an M_EOB that misleadingly looks like a clean
// "nothing more to send" — FTS-1026 §6.3 SHOULD. It is a
// no-op once our terminal frame has already gone out (s.eobSent — e.g. the
// post-EOB drain, or ReceiveFiles which pre-sends EOB) and is suppressed for a
// remote-originated termination (remoteEnded). Sets s.eobSent so the caller's
// deferred Close sends nothing further.
func (s *Session) maybeSendLocalError(err error) {
	if s.conn != nil && errors.Is(err, ErrTooManyFiles) {
		s.endForTooManyFiles()
		return
	}
	if s.conn == nil || s.eobSent {
		return
	}
	if isRemoteEnded(err) {
		// The peer's M_ERR / M_BSY ended it: Close must not answer a
		// terminal frame with an M_EOB.
		s.eobSent, s.peerEnded = true, true
		return
	}
	// sendTerminal clips the text, latches, and writes nothing onto a
	// stream a failed write may have left mid-frame.
	s.sendTerminal(CmdERR(err.Error()))
}

// endForTooManyFiles answers a peer past SetMaxInboundFiles. M_BSY, not
// M_ERR: the files not yet acknowledged are still the sender's, and a
// mailer that files M_ERR as final (this one's dialer does) must call
// again with them, not fail them. Sent even when our M_EOB is already
// out — on a receive-only session it always is — because the peer is
// mid-batch and a bare close tells it nothing. sendTerminal latches,
// and writes nothing onto a stream a failed write left mid-frame.
func (s *Session) endForTooManyFiles() {
	s.sendTerminal(CmdBSY("too many files in one session, call again"))
}

// sendChunkSize bounds how much payload a single binkp data frame carries.
// Below MaxFrameSize so we never need to negotiate; well above typical PKT size.
const sendChunkSize = 16384

// ExchangeFiles is the bidirectional binkp transfer pass for the
// outbound client direction. Files in `send` are offered in order,
// each waiting for its M_GOT; any M_FILE the peer offers — between
// our sends or in the post-M_EOB drain — is received and returned in
// `received`.
//
// binkp/1.1 §3 batch restart: after a full dual-M_EOB exchange the
// session does not necessarily end. A peer that advertised binkp/1.1
// or higher (see SupportsBatchRestart) may follow the exchange with a
// same-session reply — e.g. an AreaFix bot answering a %LIST.
// ExchangeFiles loops, sending a fresh M_EOB and draining again,
// until an EOB exchange completes with no intervening command traffic
// (the empty-roundtrip rule binkd also applies). binkp/1.0 and
// unknown-version peers terminate on the first exchange, bit-identical
// to the pre-§3 behaviour.
//
// Once one full dual-EOB exchange has completed the transfer's real
// work is done — our files are delivered + ACKed and the peer's batch
// is closed — so any later failure of the courtesy restart (a closed
// socket, EOF, a read error) resolves to a clean return.
//
// Receive semantics ARE fully interleaved: the underlying engine
// (duplex.go) runs a reader + a writer concurrently, so a peer
// streaming a large file at the same time as our own large send
// cannot deadlock under TCP backpressure — the half-duplex deadlock
// the full-duplex engine fixed.
//
// receiveFile sends its own M_GOT; the caller MUST NOT send another.
//
// Prefix invariant: the first delivered+len(skipped) files were processed —
// ACKed except for the indices listed in `skipped`, which the peer declined
// with M_SKIP (FTS-1026 non-destructive skip: requeue them for a later
// session). Files past that prefix were not attempted/ACKed. With no skips
// this reduces to the classic form: files[0:delivered] final, the rest not.
func (s *Session) ExchangeFiles(send []FileToSend) (received []ReceivedFile, delivered int, skipped []int, err error) {
	return s.exchangeFilesFrom(send, false)
}

// exchangeFilesFrom is ExchangeFiles' body, parameterised by whether a full
// dual-EOB exchange has ALREADY completed before this call. The outbound
// client (ExchangeFiles) starts with startExchanged=false — it must see a real
// exchange before treating teardown failures as clean. RestartSend passes
// startExchanged=true: the inbound receive batch (ReceiveFiles) already closed
// one dual-EOB, so the reply we now send is a §3 courtesy batch — a peer that
// ACKs it and hangs up before our closing M_EOB (or never waits for it) must
// resolve to a clean return, not a session failure (the everExchanged contract,
// the half-closed race). Mail is never lost: an un-ACKed reply
// returns delivered=0 and the caller requeues it for next poll.
func (s *Session) exchangeFilesFrom(send []FileToSend, startExchanged bool) (received []ReceivedFile, delivered int, skipped []int, err error) {
	// The full-duplex engine (duplex.go) is the only transfer engine — the legacy
	// half-duplex body was removed. ExchangeFiles and RestartSend
	// route through here; the local-error M_ERR is handled inside exchangeDuplex.
	return s.exchangeDuplex(send, startExchanged)
}

// RestartSend drives a binkp/1.1 §3 batch-restart SEND pass on a session that
// has already completed a receive batch (ReceiveFiles) — the inbound mirror of
// ExchangeFiles' restart loop. It lets the receive-only
// inbound path toss what just arrived and answer in the SAME session (e.g. an
// AreaFix %LIST reply) instead of deferring the reply to the next poll.
//
// After ReceiveFiles both s.eobSent and s.eobRecv are true (the first dual-EOB
// exchange closed), so a naive ExchangeFiles would skip its own M_EOB — its
// `if !s.eobSent` guard would suppress the closing frame. RestartSend clears the
// per-batch EOB flags first (the same reset ExchangeFiles performs between its
// own restart batches), then delegates to ExchangeFiles so the full, tested
// restart machinery is reused unchanged: the local-error M_ERR defer, the
// everExchanged clean-return contract (a peer that already hung up resolves to a
// clean return, not a session failure), and the post-EOB drain that still
// RECEIVES any batch the peer pushes back during our send.
//
// It MUST only be called when the peer advertised binkp/1.1+; a binkp/1.0 peer
// terminates on the first EOB and would mis-frame a late M_FILE. The guard below
// makes a wrong call a safe no-op (nothing sent, nothing received) rather than a
// wire violation — but the caller is still expected to gate on
// SupportsBatchRestart() BEFORE planning/claiming the outbound: claiming
// queued files for a peer we cannot restart to would strand them.
//
// Return shape mirrors ExchangeFiles exactly: received carries any files the
// peer offered DURING the restart (it receives while sending), and delivered /
// skipped / err follow the same processed-prefix invariant. The caller MUST
// publish received and account the ACKed files as delivered, the skipped ones
// as requeued-for-later, and the unprocessed suffix as requeued on error.
func (s *Session) RestartSend(send []FileToSend) (received []ReceivedFile, delivered int, skipped []int, err error) {
	if !s.SupportsBatchRestart() {
		s.logger.Debug("RestartSend: peer is not binkp/1.1+, skipping restart batch")
		return nil, 0, nil, nil
	}
	// Clear the closed first-exchange EOB flags so the send-pass emits a fresh
	// M_EOB after our reply files (mirrors the "Restart:" reset above). Pass
	// startExchanged=true: ReceiveFiles already completed a dual-EOB, so a
	// peer that ACKs the reply then hangs up before our closing M_EOB resolves
	// cleanly instead of erroring the session (the half-closed race).
	s.eobRecv = false
	s.eobSent = false
	return s.exchangeFilesFrom(send, true)
}

func (s *Session) sendEOB() error {
	if s.eobSent || s.terminalSent || s.writeFailed {
		return nil
	}
	s.eobSent = true
	s.logger.Debug("sending M_EOB")
	return s.writeFrame(CmdEOB())
}
