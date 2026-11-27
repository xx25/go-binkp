package binkp

// Full-duplex transfer engine. This is the ONLY implementation of
// exchangeFilesFrom — the legacy half-duplex body was removed.
// Where the now-removed legacy engine
// wrote each outbound file whole before reading (so two half-duplex peers each
// sending a large file can deadlock under TCP backpressure), this engine runs a
// reader goroutine + a writer goroutine joined to a select-style coordinator,
// so reading and writing are multiplexed as one loop. The unbuffered
// outboundCh is the "is the socket writable?" proxy: while the writer is blocked
// inside WriteFrame the send case is not ready, so the coordinator keeps
// draining inbound, and neither direction can wedge.
//
// INCREMENT (a) implemented the common bidirectional path (non-NR send; receive
// where the peer's announced offset already matched the bytes held).
//
// INCREMENT (b) — this file now also implements, without s.pending:
//   - NR send (FTS-1028): when the peer advertised OPT NR we announce M_FILE with
//     offset -1, withhold the body until the peer's M_GET names a resume offset,
//     then re-emit a corrected M_FILE(off) and stream from there (the awaitingGet
//     sub-state in dpxProduce/dpxHandleGet);
//   - M_GET offset-negotiation receive (resume): when the peer's announced offset
//     differs from the bytes we hold we queue M_GET(have) and move the inbound
//     file to an await-resend state, re-expressing every reconcileOffset branch as
//     per-frame dispatch — the corrected M_FILE resend, a DATA frame (peer ignored
//     M_GET, streaming from its announced offset), a matching inbound M_SKIP (peer
//     declines the resend), and foreign control / a different file's M_FILE (the
//     coordinator already routes each to its own handler). s.pending is never used.
// This is the ONLY transfer engine — the legacy half-duplex body was removed
//. s.pending stays (the pure ReceiveFiles path uses it via
// reconcileOffset); only the legacy SEND helpers (drainTrailingNULs et al.) went.

import (
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// inMsg is one frame the reader goroutine delivers to the coordinator. A read
// error or EOF arrives as err (with f == nil); the coordinator decides whether
// it is fatal (no exchange yet) or a clean post-exchange close.
type inMsg struct {
	f    *Frame
	wire int
	err  error
}

// dpxInbound is the file currently being assembled from inbound frames.
type dpxInbound struct {
	name      string
	size      int64
	timestamp int64
	sink      PartialWriter
	written   int64

	// Offset-negotiation: set between queueing M_GET(requested) and
	// the peer's resend. While awaitingResend, the next frame for this file is
	// resolved per reconcileOffset's decision table — a corrected M_FILE (truncate
	// to its offset), a DATA frame (peer ignored M_GET → truncate to `announced`
	// and stream), or a matching M_SKIP (peer declines → finalize as skipped). A
	// different file's M_FILE / foreign control is routed by the coordinator to its
	// own handler. requested is the offset we asked for (== have at M_GET time);
	// announced is the peer's ORIGINAL M_FILE offset (for the ignored-M_GET case).
	awaitingResend bool
	requested      int64
	announced      int64
}

// dpxAck is a queued control frame to send, optionally carrying a finalized
// inbound file to PUBLISH (append to received) only once its M_GOT has actually
// reached the wire. This upholds the publish-after-ACK contract: a file appears in
// the returned slice only after we have sent its M_GOT, so a session failure
// before the ACK is flushed leaves the file un-published and the peer resends it
// — never a publish-without-ACK (which would dupe). file is nil for control-only
// acks (refuse-list / AcceptSkip M_GOT, AcceptRefuse M_SKIP, TIC-refuse M_GOT).
type dpxAck struct {
	frame *Frame
	file  *ReceivedFile
}

// dpxState is all coordinator-owned state for one full-duplex exchange. Only the
// coordinator goroutine touches it (the reader/writer do I/O + channels only),
// so it needs no locks.
type dpxState struct {
	send      []FileToSend
	sendMtime []int64 // per-file mtime, computed once (matches legacy sendFileWithReceive)
	// sendSrc is the open streamed source of send[sendSrcIdx] (nil for an
	// inline file, or before the first chunk). sendErr is a local read or
	// open failure dpxChunk recorded; the coordinator fails the session on
	// it, since a file half-announced cannot be un-announced.
	sendSrc    io.ReadSeekCloser
	sendSrcIdx int
	sendErr    error
	sendIdx    int // index of the outbound file currently being sent/awaited
	delivered  int // count of ACKed files — advanced only when a matching M_GOT
	//                   has been seen AND the whole file's writes have CONFIRMED.

	// skipped lists the indices of outbound files the peer declined with a
	// matching M_SKIP (FTS-1026 non-destructive skip: "don't send it this
	// session"). Such a file is neither delivered nor an error — the batch
	// advances past it and the caller requeues it for a later session.
	// Invariant: sendIdx == delivered + len(skipped) at all times, so
	// send[:sendIdx] is the processed prefix and skipped ⊂ [0, sendIdx).
	skipped []int

	// sendReset is set when an inbound frame (a matched M_SKIP, or an M_GET
	// repositioning the current file) invalidated the send position that
	// already-produced frames were computed from. The coordinator consumes it
	// right after frame dispatch: a not-yet-handed position frame (data chunk /
	// M_FILE) is discarded and re-produced from the new position, and an
	// in-flight one is marked stale (staleFrame) so its writeDone confirmation
	// cannot advance the new position's trackers.
	sendReset  bool
	staleFrame *Frame

	// Handed-to-writer position (advanced in onHandoff): gates dpxProduce (what
	// to slice next) and the matchGot "all bytes handed off" guard.
	sentHeader bool // M_FILE header for send[sendIdx] handed to the writer
	sendOff    int  // bytes of send[sendIdx].Data handed to the writer (>= sendBase)

	// NR send sub-state (FTS-1028). For an NR peer the first M_FILE
	// announces offset -1 and withholds the body: awaitingGet is set when that
	// announce is handed to the writer and cleared when the peer's M_GET names the
	// resume offset (dpxHandleGet). peerGaveGet then gates the header offset
	// (dpxProduce emits the real sendBase instead of -1) and sendBase is the data
	// offset to (re)start from (0 for a normal send, the M_GET offset on resume).
	awaitingGet bool
	peerGaveGet bool
	sendBase    int

	// Write-CONFIRMED position (advanced in dpxOnSent on writeDone success): the
	// delivered prefix may only advance once the whole file is confirmed on the
	// wire, so a premature/stale M_GOT followed by a write failure never reports
	// a file as delivered (the caller would otherwise delete its outbound file).
	headerConfirmed bool // M_FILE header writeDone succeeded
	confirmedOff    int  // bytes of send[sendIdx].Data whose writeDone succeeded
	gotMatched      bool // a matching M_GOT for send[sendIdx] has arrived

	// eofFrameSent records that the zero-length data frame terminating the
	// CURRENT outbound file has been handed to the writer. binkd detects a
	// file's end only when a data frame arrives, so a header with NO bytes to transmit — a 0-byte file, or
	// a resume the peer requested at offset == size — must still be followed
	// by one empty data block or the peer waits forever. binkd emits exactly
	// the same block in the same situation.
	// Ordinary files never reach this: their last non-empty chunk completes
	// the file on both engines.
	eofFrameSent bool

	// ackedNoBody records an M_GOT that answered our NR "-1" announce before
	// any body was streamed — the peer already holds the file and said so
	// instead of sending M_GET (binkd does this). The file IS on the
	// peer, so it is delivered even though confirmedOff never moved; this
	// flag is what dpxTryAdvanceDelivered accepts in place of the
	// bytes-confirmed gate.
	ackedNoBody bool

	// ndUnproven is the value d.delivered took when the most recent file was
	// ACKED but not yet proven COMMITTED on an ND peer; 0 when nothing is
	// outstanding. Under binkd's ND the peer holds an ACKed file
	// uncommitted, so an M_GOT alone no longer means delivered — see
	// dpxNDProven / dpxNDRecordUnproven. Only ever
	// one file can be outstanding, because the peer must answer our NEXT
	// M_FILE before we can ACK a further one.
	ndUnproven int

	// getRepos counts M_GET repositions honoured for the CURRENT outbound
	// file (reset when the file advances). A legitimate resume needs one;
	// this bounds a peer that spams M_GET to make us restream the same file
	// forever — each honoured M_GET rearms the idle deadline, so without a
	// cap there is no timeout backstop. Past maxGetRepositions further M_GETs
	// are ignored.
	getRepos int

	received []ReceivedFile
	inFile   *dpxInbound // inbound file in progress, or nil

	// ackQueue: control frames to emit (+ optional publish-on-ACK file).
	// Bounded in memory, not in length — see dpxAckQueue.
	ackQueue dpxAckQueue

	// eobNeverSent: the session closed softly (the peer's M_ERR/M_BSY
	// after its M_EOB) before our own M_EOB was written.
	eobNeverSent bool

	// refillDone: the caller's RefillFunc returned nothing (or none is
	// set); the send list is complete and M_EOB may go out.
	refillDone bool

	batchNum int
	// Per-batch counters for the §3 empty-exchange detector (reset each batch).
	outboundThisBatch     int
	inboundOfferThisBatch bool
}

// sendQuiescent reports whether the send side has nothing left to offer this
// batch: a restart batch (>1) sends nothing, and batch 1 is done once every
// file has been sent and ACKed (sendIdx past the end).
func (d *dpxState) sendQuiescent() bool { return d.batchNum > 1 || d.sendIdx >= len(d.send) }

// maxGetRepositions caps how many M_GET repositions we honour for one
// outbound file per session. A legitimate resume needs a single M_GET; the
// slack tolerates a flaky peer without letting a hostile one loop us
// indefinitely (each honoured M_GET rearms the idle deadline).
const maxGetRepositions = 8

// resetSendTrackers clears every per-file send tracker so the next outbound
// file starts clean — used when the delivered prefix advances and when a
// peer's M_SKIP defers the current file.
func (d *dpxState) resetSendTrackers() {
	d.sentHeader = false
	d.sendOff = 0
	d.headerConfirmed = false
	d.confirmedOff = 0
	d.gotMatched = false
	// NR sub-state: the next file re-decides NR from s.peerNR.
	d.awaitingGet = false
	d.peerGaveGet = false
	d.sendBase = 0
	d.getRepos = 0
	d.eofFrameSent = false
	d.ackedNoBody = false
}

// dpxNDRecordUnproven marks the file just counted as delivered as ACKed but
// not yet proven committed on an ND peer. Called only
// while ndSendActive.
func (d *dpxState) dpxNDRecordUnproven() { d.ndUnproven = d.delivered }

// dpxNDProven releases the outstanding ND file: we have observed something
// that can only have happened AFTER the peer processed our next M_FILE (its
// ACK / skip / M_GET for that file), or its M_EOB in a restart batch, which
// can only follow its reading of our batch-1 M_EOB. Either way the held file
// is committed on the peer.
func (d *dpxState) dpxNDProven() { d.ndUnproven = 0 }

// queueAck enqueues a control-only ack (nothing to publish).
func (d *dpxState) queueAck(f *Frame) { d.ackQueue.push(dpxAck{frame: f}) }

// queueAckPublish enqueues an M_GOT whose finalized file is published only once
// the M_GOT itself has reached the wire (publish-after-ACK contract — see dpxAck).
func (d *dpxState) queueAckPublish(f *Frame, rf ReceivedFile) {
	d.ackQueue.push(dpxAck{frame: f, file: &rf})
}

// maxSafeUnixTime is the largest M_FILE timestamp a peer whose `long` is 32
// bits reads back as the number we sent. binkd is that peer everywhere
// Windows is: it reads the field as unsigned and narrows it to long,
// so 2^31 and above arrive NEGATIVE — and its partial-file bookkeeping
// then writes that negative value out as unsigned (18446744071857039326)
// and reads it back signed, which no longer matches. It cannot find the
// temp file it just wrote, and answers `M_ERR Local error saving file` —
// after taking the whole file. Measured against 999:4/5555 (binkd/1.1a-113/Win32): a bundle whose
// announced time was 2442455006 was refused on every retry for an hour.
//
// No real mtime reaches this ceiling before 2038, so clamping costs nothing
// today and keeps a broken or synthesised timestamp from stalling mail.
const maxSafeUnixTime int64 = 1<<31 - 1

// sendFileMtime is the M_FILE timestamp for an outbound file, computed exactly
// as the legacy sendFileWithReceive does (so a peer's echoed M_GOT matches),
// then held inside the 32-bit-safe positive range — see maxSafeUnixTime.
//
// An out-of-range value is replaced by one derived from the file's own BYTES,
// never by the ceiling itself. Saturating would map every such file to the one
// constant 2147483647, and the receiver keys a resume on (name, size, time):
// two files sharing a name and a size — a bundle name is reused, and equal
// sizes are ordinary — would collide there, letting a partial from one splice
// onto the other with a prefix from the first and a tail from the second, and
// no error raised on either side. Content-deriving keeps distinct bytes
// distinct, which is the property the key is FOR. Reachable only from a
// synthesised or corrupt mtime today, and from real ones after 2038.
func sendFileMtime(f FileToSend) int64 {
	if f.Mtime.IsZero() {
		return time.Now().Unix()
	}
	t := f.Mtime.Unix()
	if t >= 1 && t <= maxSafeUnixTime {
		return t
	}
	if f.Open != nil {
		// A streamed file's bytes are not in hand; the caller stamps a
		// safe Mtime (a spool bundle's resume time) and this is the
		// never-zero fallback for one that did not.
		return 1
	}
	return safeMtimeFromBytes(f.Data)
}

// safeMtimeFromBytes maps a file's bytes to a stable timestamp inside the
// 32-bit-safe positive range. Same bytes ⇒ same value (so a resume across
// sessions still matches), different bytes ⇒ almost certainly a different one.
// Empty/absent data biases to 1 rather than 0: a 0 is time.Unix(0,0), which is
// NOT the zero time.Time, so the IsZero() fallback above would not rescue it.
func safeMtimeFromBytes(data []byte) int64 {
	sum := crc32.ChecksumIEEE(data) & 0x7FFFFFFF
	if sum == 0 {
		sum = 1
	}
	return int64(sum)
}

// exchangeDuplex is the full-duplex implementation of exchangeFilesFrom.
// skipped lists the send indices the peer declined with M_SKIP (deferred to a
// later session, not delivered, not fatal — see dpxState.skipped).
func (s *Session) exchangeDuplex(send []FileToSend, startExchanged bool) (received []ReceivedFile, delivered int, skipped []int, err error) {
	// Debug (not Info): the full-duplex engine runs on every binkp exchange (it is
	// the only transfer engine), so a per-session Info line would be pure noise.
	s.logger.Debug("binkp: using full-duplex transfer engine", "files", len(send), "startExchanged", startExchanged)

	// Local-error M_ERR (registered first → runs LAST): emit M_ERR on a LOCAL failure before
	// the deferred Close's M_EOB. It runs AFTER teardown has joined the writer
	// goroutine, so our direct writeFrame can't race the writer on the same
	// conn. No-op once eobSent or for a remote-ended error.
	defer func() {
		if err != nil {
			s.maybeSendLocalError(err)
		}
	}()

	d := &dpxState{}
	d.ackQueue.dir = s.config.ReceiveSpoolDir

	// The negotiated ND mode, once per session. Every
	// handshake OPT has been parsed by now. Info only when the peer put ND
	// on the table at all — most sessions never do, and the Debug line
	// above already says the engine ran.
	if s.peerND || s.peerNDA {
		s.logger.Info("binkp ND: negotiated mode",
			"nd_send", s.ndSendActive(), "peer_nd", s.peerND, "peer_nda", s.peerNDA,
			"we_nda", s.config.OfferNDA, "peer_nr", s.peerNR, "remote_ver", s.remoteInfo.Version)
	}

	// ND: an ND peer holds each ACKed file UNCOMMITTED
	// until it sees our next M_FILE or M_EOB, so on a session that ends in
	// ERROR the last ACKed file may never have been committed there. Report
	// it as undelivered: the caller requeues that row, and the re-offer costs
	// no bytes — the peer answers M_GET at offset == size and we close the
	// file with the terminating empty frame. Reporting it delivered instead
	// would strand the peer's held copy for good.
	//
	// A clean exchange withholds nothing (every proof event has fired, or the
	// peer committed on our M_EOB), so no row can loop on this.
	defer func() {
		// Also on the soft close that reports nil (the peer's M_ERR/M_BSY
		// after its M_EOB) when our own M_EOB never went out: that M_EOB
		// was the commit, and the peer left without reading it.
		if (err == nil && !d.eobNeverSent) || !s.ndSendActive() || d.ndUnproven == 0 || d.ndUnproven != delivered {
			return
		}
		delivered--
		s.logger.Info("binkp ND: last ACKed file is uncommitted on the peer after a failed session; requeueing it",
			"delivered_reported", delivered, "acked", d.ndUnproven, "error", err)
	}()

	inboundCh := make(chan inMsg, 4)
	outboundCh := make(chan *Frame) // unbuffered: the writable-proxy (§2.2)
	writeDoneCh := make(chan error)
	quit := make(chan struct{})
	var wg sync.WaitGroup

	// Capacity clipped: a refill appends, and must not write into the
	// caller's array.
	d.send = send[:len(send):len(send)]
	d.sendMtime = make([]int64, len(send))
	for i := range send {
		d.sendMtime[i] = sendFileMtime(send[i])
	}

	// teardown (registered second → runs FIRST): stop the goroutines, unblock a
	// parked Read or a mid-WriteFrame writer (closing channels can't — only a
	// past deadline does), join them, then RE-ARM a short deadline so the local-error M_ERR
	// defer can still write its M_ERR. Finally release any half-received sink.
	//
	// Re-armed, never CLEARED: a cleared deadline is what let that terminal
	// write park on a blackholed peer until the kernel gave up, holding the
	// session slot ~16 min past the TransferTimeout that already failed it
	// (terminalWriteTimeout, session.go).
	defer func() {
		close(quit)
		_ = s.conn.SetDeadline(time.Now().Add(-time.Second))
		wg.Wait()
		_ = s.conn.SetDeadline(time.Now().Add(terminalWriteTimeout))
		d.dpxCloseSource()
		if d.inFile != nil {
			// Completion pairing: an accepted offer still mid-receive at
			// teardown ends Abandoned (a persistent partial keeps its bytes).
			s.fileResult(d.inFile.name, d.inFile.size, d.inFile.timestamp, FileAbandoned)
			_ = d.inFile.sink.Close()
		}
		// Any ack still queued at exit was NOT sent (and its file NOT published),
		// so a persistent-sink handoff (.done renamed by Finalize) is now an
		// orphan — the legacy path removeHandoff()s it on an M_GOT write failure.
		// Published files (M_GOT sent) were popped from ackQueue and are the
		// caller's to own, so they are never touched here.
		d.ackQueue.drain(func(a dpxAck) {
			if a.file != nil {
				if a.file.Path != "" {
					removeHandoff(a.file.Path)
				}
				// The receive finished but its M_GOT never reached the wire —
				// the peer will resend; the accepted offer ends Failed.
				s.fileResult(a.file.Name, a.file.Size, a.file.Timestamp, FileFailed)
			}
		})
		if d.ackQueue.err != nil {
			s.logger.Error("binkp: acknowledgement queue failed; the session was ended. "+
				"If the queue file could not be read back, files received but never "+
				"acknowledged are still staged and may be tossed although the peer "+
				"will send them again",
				"error", d.ackQueue.err, "unread", d.ackQueue.spilled, "peer", s.peerKey)
		}
		d.ackQueue.close()
	}()

	wg.Add(2)
	go s.dpxReader(inboundCh, quit, &wg)
	go s.dpxWriter(outboundCh, writeDoneCh, quit, &wg)

	maxBatches := s.effectiveMaxBatches()
	everExchanged := startExchanged
	for {
		d.batchNum++
		s.batch = d.batchNum
		s.phase = PhaseXfer
		if d.batchNum > maxBatches {
			if everExchanged {
				s.logger.Warn("binkp duplex: max batches reached", "max", maxBatches)
				return d.received, d.delivered, d.skipped, nil
			}
			return d.received, d.delivered, d.skipped, fmt.Errorf("too many batches before any EOB exchange")
		}
		d.outboundThisBatch = 0
		d.inboundOfferThisBatch = false

		drainErr, fatal := s.dpxRunBatch(d, inboundCh, outboundCh, writeDoneCh, everExchanged)
		if fatal != nil {
			return d.received, d.delivered, d.skipped, fatal
		}

		// A full exchange means BOTH EOBs were exchanged this batch — not the
		// peer's M_EOB alone (which would let us declare success before flushing
		// our own EOB + pending ACKs). dpxRunBatch only returns nil drainErr once
		// dual-EOB + quiescence held, so this is true on a clean batch return.
		if s.eobSent && s.eobRecv {
			everExchanged = true
		}

		// No full exchange yet → the batch outcome is a genuine failure.
		if !everExchanged {
			if drainErr == io.EOF {
				return d.received, d.delivered, d.skipped, fmt.Errorf("peer closed before EOB")
			}
			if drainErr != nil {
				return d.received, d.delivered, d.skipped, fmt.Errorf("read after EOB: %w", drainErr)
			}
			return d.received, d.delivered, d.skipped, fmt.Errorf("peer did not send M_EOB")
		}

		// From here a full exchange HAS completed — every outcome is nil error.
		if !s.SupportsBatchRestart() {
			return d.received, d.delivered, d.skipped, nil
		}
		if drainErr != nil {
			// Peer closed / idle after a completed exchange — the common
			// "1.1 peer with nothing more just hangs up" case.
			return d.received, d.delivered, d.skipped, nil
		}
		// §3 empty-exchange detector: a batch is empty — and the session done —
		// iff we sent no file AND the peer offered no M_FILE this batch. An
		// inbound offer counts however it ended — received, ack-dropped,
		// declined or resend-abandoned — because the peer's own heuristic
		// (binkd's empty-batch test) counts the M_FILE command frames, not the
		// delivery outcome; treating a refused-only batch as empty would have
		// us terminate while the peer restarts. We still do NOT count bare command chatter: a receive-heavy
		// peer ACKs late (its M_GOTs follow its M_EOB), so trailing batch-N
		// ACKs can land in our batch N+1 — counting them (binkd's <=2
		// heuristic) would make the two peers DISAGREE on restart-vs-terminate
		// and one would wait out the timeout. The per-batch dual-EOB sync
		// guarantees we have already seen every M_FILE the peer sent this
		// batch before we decide, so inboundOfferThisBatch is reliable.
		if d.outboundThisBatch == 0 && !d.inboundOfferThisBatch {
			if !s.closeFirst() {
				s.dpxLingerAfterEmpty(inboundCh, outboundCh, writeDoneCh)
			}
			return d.received, d.delivered, d.skipped, nil
		}
		// Restart: clear the per-batch EOB flags and loop.
		s.eobRecv = false
		s.eobSent = false
	}
}

// dpxRunBatch runs the coordinator select loop for one batch. It returns when
// the batch completes cleanly (dual-EOB + nothing pending; drainErr nil), when a
// soft read error/EOF arrives after a completed exchange (drainErr set, fatal
// nil), or when a fatal error occurs (fatal set).
func (s *Session) dpxRunBatch(d *dpxState, inboundCh chan inMsg, outboundCh chan *Frame, writeDoneCh chan error, everExchanged bool) (drainErr error, fatal error) {
	var pendingOut *Frame // next frame to write; computed lazily
	var inFlight *Frame   // handed to the writer, not yet confirmed on the wire
	// readClosed: the peer's read side went away (EOF/error) AFTER a completed
	// exchange. We stop reading and FLUSH any pending M_GOT acks so the
	// corresponding received files get published before returning softErr —
	// rather than abandoning them unsent (which would force a needless resend).
	var readClosed bool
	var softErr error
	s.dpxArmDeadline(d, everExchanged)
	for {
		// Normal batch complete: both EOBs seen, nothing queued/mid-write, no
		// inbound file in progress, and the send side is quiescent.
		if !readClosed && s.eobSent && s.eobRecv && pendingOut == nil && inFlight == nil &&
			d.inFile == nil && d.ackQueue.len() == 0 && d.sendQuiescent() {
			return nil, nil
		}
		// readClosed: once every pending ack is flushed and any in-flight write
		// confirmed, close — clean iff our send side is quiescent, else a non-nil
		// error so the undelivered suffix requeues (dpxSoftClose).
		if readClosed && pendingOut == nil && inFlight == nil && d.ackQueue.len() == 0 {
			return s.dpxSoftClose(d, softErr)
		}

		if pendingOut == nil && inFlight == nil {
			if readClosed {
				// Flush ONLY queued control acks (publishing their files); do not
				// keep streaming our outbound to a peer that can no longer ACK.
				if d.ackQueue.len() > 0 {
					pendingOut = d.ackQueue.front()
				}
			} else {
				pendingOut = s.dpxProduce(d)
				if d.sendErr != nil {
					// A streamed file could not be read: the peer has (or is
					// about to have) its M_FILE and will never see the bytes.
					// Fail the session so the file and everything after it requeue.
					return nil, d.sendErr
				}
			}
			pendingOut = s.peerWireForm(pendingOut)
			if pendingOut != nil {
				// The write deadline belongs to the writer's own progress.
				// It is armed HERE, before the frame is offered: the writer
				// is idle (nothing is in flight), takes the frame at once,
				// and may be inside Write before the select below returns —
				// with whatever deadline is on the connection. After a long
				// receive in which we wrote nothing, that would be one that
				// passed long ago, and the acknowledgement would fail on it.
				s.dpxArmWriteDeadline(d, everExchanged)
			}
		}
		var outCh chan *Frame
		if pendingOut != nil && inFlight == nil {
			outCh = outboundCh
		}
		inCh := inboundCh
		if readClosed {
			inCh = nil // reader is gone; only flush output now
		}
		// No backpressure on the reader: an unsent acknowledgement never
		// stops us taking frames (a half-duplex sender legitimately reads
		// none until its batch is out). The queue is bounded in memory by
		// spilling to a session file (dpxAckQueue), each received file was
		// admitted against the disk before it was staged, and a writer
		// that makes no progress ends the session at its own deadline.
		if d.ackQueue.err != nil {
			// Confirm the write in flight FIRST, as every terminal path
			// does: it is usually the head acknowledgement, and if it
			// has reached the wire its file is the peer's no longer —
			// it must be published (dpxOnSent), not removed at teardown
			// as one that was never acknowledged.
			s.dpxConfirmInFlight(d, &inFlight, writeDoneCh)
			return nil, d.ackQueue.err
		}

		select {
		case m := <-inCh:
			if m.err != nil {
				// Confirm any in-flight write BEFORE the clean-vs-fatal decision:
				// the peer can OBSERVE our terminal frame (M_EOB, or a file's last
				// chunk) on the wire and react + close before the coordinator
				// processed our own writeDone — so s.eobSent / the delivered prefix
				// would still be lagging the wire here. Draining it now updates those
				// flags so the everExchanged test reflects what actually reached the
				// peer; otherwise a fully-completed dual-EOB exchange is misread as a
				// pre-exchange close and errored spuriously (the file's M_GOT then
				// never flushes -> a needless resend, though publish-after-ACK keeps it from
				// dup-publishing). No-op when nothing is in flight; bounded by
				// dpxConfirmInFlight's deadline so a wedged write can't hang us.
				writeErr := s.dpxConfirmInFlight(d, &inFlight, writeDoneCh)
				// Soften a read error/EOF to a clean post-exchange close ONLY
				// when a full dual-EOB has completed (this batch or a prior one).
				// The peer's M_EOB ALONE is not enough — we may still owe our own
				// M_EOB and pending M_GOT acks. With pending acks, switch to
				// readClosed (flush acks) instead of returning immediately, so
				// received files are published before we report the close.
				if everExchanged || (s.eobSent && s.eobRecv) {
					// Flush pending acks (publish their files) before closing —
					// but ONLY if the in-flight write SUCCEEDED. If it FAILED, the
					// writer goroutine has already exited (dpxWriter returns on a write
					// error), so entering readClosed and handing it the queued M_GOT
					// (`outboundCh <- pendingOut`) would block the coordinator forever
					// on a dead writer (no receiver, no deadline on a channel send).
					// On write failure close out via dpxSoftClose instead: the
					// unpublished received files stay queued, teardown removeHandoff's
					// them, and the peer resends. dpxSoftClose decides clean-vs-
					// error from send quiescence (a partial RestartSend must surface a
					// non-nil error so the suffix requeues — the caller ignores the
					// remainder on a nil error). inFlight is nil here (just confirmed),
					// so only the ack queue can still hold output.
					if writeErr == nil && d.ackQueue.len() > 0 {
						readClosed = true
						softErr = m.err
						pendingOut = nil // discard non-ack work; readClosed flushes acks only
						continue
					}
					return s.dpxSoftClose(d, m.err)
				}
				// Genuine pre-exchange close: no dual-EOB ever completed (the
				// in-flight write, if any, was confirmed above but did not amount to
				// our M_EOB), so the session failed before any exchange.
				if m.err == io.EOF {
					return nil, fmt.Errorf("peer closed before EOB")
				}
				// We sent our M_EOB but the peer never sent its own and then the
				// read deadline fired (a stalled peer): surface the missing M_EOB
				// explicitly, matching the legacy "peer did not send M_EOB" contract
				// rather than a generic "read frame: timeout". Gated on eobSent &&
				// !eobRecv so an unrelated mid-receive timeout keeps its raw cause.
				if s.eobSent && !s.eobRecv {
					return nil, fmt.Errorf("peer did not send M_EOB: %w", m.err)
				}
				return nil, fmt.Errorf("read frame: %w", m.err)
			}
			s.bytesIn += int64(m.wire)
			s.trace(DirIn, m.f, m.wire, false)
			if herr := s.dpxHandleInbound(d, m.f); herr != nil {
				// A terminal inbound frame (M_ERR/M_BSY). Confirm a pending write
				// first so a file the peer ACKed just before it is counted toward
				// delivered (finding 2 — otherwise we under-report and resend it).
				s.dpxConfirmInFlight(d, &inFlight, writeDoneCh)
				// everExchanged contract (mirrors legacy drainPostEOB, send.go
				// §M_ERR/§M_BSY): an M_ERR/M_BSY arriving AFTER the peer's M_EOB —
				// a prior batch's everExchanged, or this batch's eobRecv — is the
				// peer's courtesy-restart abort. The transfer's real work is done, so
				// it resolves to a CLEAN return, exactly like a post-exchange EOF, NOT
				// a failure (otherwise a completed transfer is spuriously failed +
				// requeued). Before any exchange it stays fatal. Only the terminal-
				// status frames are softened: an M_SKIP of our own outbound (a real
				// delivery failure) and protocol-violation errors are not M_ERR/M_BSY,
				// so they stay fatal regardless.
				if m.f.Command && (m.f.Type == M_ERR || m.f.Type == M_BSY) &&
					(everExchanged || s.eobRecv) {
					// Unlike the synchronous legacy engine, our own M_EOB may still be
					// sitting in pendingOut (unsent) when we read the peer's terminal
					// frame, so s.eobSent can lag. If our send side is quiescent (every
					// file delivered), that pending M_EOB is now moot — the peer ended
					// the session — so mark the obligation fulfilled. Without this the
					// outer loop's everExchanged test (s.eobSent && s.eobRecv) misses
					// the completed exchange and re-wraps this clean close as a "read
					// after EOB" failure. (The local-error M_ERR is unaffected: the error is remoteEnded,
					// which maybeSendLocalError already suppresses.)
					if d.sendQuiescent() {
						if !s.eobSent {
							// Our M_EOB never went: under ND it was the
							// commit of the last ACKed file.
							d.eobNeverSent = true
						}
						s.eobSent = true
					}
					return s.dpxSoftClose(d, herr)
				}
				return nil, herr
			}
			// The frame just handled reset the send position (a matched M_SKIP
			// advanced past the current file, or an M_GET repositioned it).
			// Frames computed from the OLD position must not act on the new
			// one: a produced-but-not-handed data chunk / M_FILE is discarded
			// here and re-produced from the new position; a frame already with
			// the writer is marked stale so dpxOnSent ignores its confirm.
			// (At most one of pendingOut/inFlight is non-nil — the loop only
			// produces while nothing is in flight.) Queued acks and M_EOB are
			// position-independent and flow unchanged.
			if d.sendReset {
				d.sendReset = false
				if pendingOut != nil && dpxPositionFrame(pendingOut) {
					pendingOut = nil
				}
				if inFlight != nil && dpxPositionFrame(inFlight) {
					d.staleFrame = inFlight
				}
			}
			// Re-arm AFTER handling so the deadline reflects post-state: e.g. a
			// restart M_FILE just set inFile, so an active receive gets the full
			// TransferTimeout, not the short post-EOB probe window.
			//
			// The READ deadline only. What the peer sends says nothing about
			// whether it is reading: re-arming the write deadline here let a
			// peer that never reads keep a blocked write — and the session's
			// slot — alive for as long as it kept sending anything at all.
			s.dpxArmReadDeadline(d, everExchanged)
		case outCh <- pendingOut:
			s.dpxOnHandoff(d, pendingOut) // position advances when the writer takes it
			inFlight = pendingOut
			pendingOut = nil
		case werr := <-writeDoneCh:
			if werr != nil {
				if readClosed {
					return s.dpxSoftClose(d, softErr) // flush write failed; clean iff quiescent
				}
				// The peer hung up under our write AFTER a completed exchange:
				// the half-closed race seen from the WRITE side. It took
				// our last file, ACKed it and closed while our M_EOB was still
				// going out, and the write fails with EPIPE / ECONNRESET
				// instead of the read side's EOF (7 of 300 loaded runs of
				// TestRestartSendSameSessionReply, 2026-11-02). The read side
				// softens exactly this; here it errored a completed transfer
				// and requeued the reply for a resend. The peer's M_GOT and
				// M_EOB are still in the reader's hands — drain them so the
				// delivered prefix is what reached the peer — then close clean
				// iff quiescent, else with the error that requeues the suffix.
				if everExchanged || (s.eobSent && s.eobRecv) {
					return s.dpxDrainAfterWriteError(d, inboundCh, werr)
				}
				return nil, fmt.Errorf("write frame: %w", werr)
			}
			wire := frameWireSize(inFlight)
			s.bytesOut += int64(wire)
			s.trace(DirOut, inFlight, wire, false)
			s.dpxOnSent(d, inFlight)
			inFlight = nil
			s.dpxArmDeadline(d, everExchanged)
		}
	}
}

// dpxLingerAfterEmpty runs once we have judged the session over (an empty
// batch after a completed exchange): it gives the peer peerCloseGrace to
// hang up first, and answers an empty batch it opens anyway.
//
// A peer can disagree about "empty". MBSE's mbcico counts every command
// frame of the batch, its own included, and always sends "M_NUL TRF" in
// the first one — so TRF plus the two M_EOBs make it start batch 2 on an
// empty poll with any peer. Its batch 2 is just its M_EOB; answered with
// ours it counts two frames and ends. Unanswered, we hung up on it
// mid-batch: "tty_read: error flag", rc=108, on every poll. Nothing but
// M_EOB is answered; the engine has already decided, and a file offered
// now simply stays queued at the peer.
func (s *Session) dpxLingerAfterEmpty(inboundCh chan inMsg, outboundCh chan *Frame, writeDoneCh chan error) {
	s.peerCloseWaited = true
	_ = s.conn.SetDeadline(time.Now().Add(peerCloseGrace))
	for answered := 0; ; {
		m := <-inboundCh
		if m.err != nil {
			return // the peer hung up, or the grace ran out (the reader has exited)
		}
		s.bytesIn += int64(m.wire)
		s.trace(DirIn, m.f, m.wire, false)
		if !m.f.Command || m.f.Type != M_EOB || answered >= 2 {
			continue
		}
		answered++
		eob := CmdEOB()
		outboundCh <- eob
		if werr := <-writeDoneCh; werr != nil {
			return
		}
		wire := frameWireSize(eob)
		s.bytesOut += int64(wire)
		s.trace(DirOut, eob, wire, false)
		_ = s.conn.SetDeadline(time.Now().Add(peerCloseGrace))
	}
}

// dpxPositionFrame reports whether a frame's effect depends on the current
// send position: outbound data chunks (their bytes are sliced at a specific
// offset) and M_FILE headers (their confirm sets headerConfirmed for a
// specific announce). Control acks and M_EOB are position-independent.
func dpxPositionFrame(f *Frame) bool {
	return !f.Command || f.Type == M_FILE
}

// dpxSoftClose decides the result of a post-exchange close (peer EOF/error after
// a completed dual-EOB). If our send side is quiescent (every outbound file
// delivered), it is a clean close → return the soft error as drainErr (the outer
// loop maps it to nil). If outbound files remain UNDELIVERED, it must be a
// non-nil terminal error carrying the delivered prefix: the caller requeues
// the undelivered suffix ONLY on a non-nil xferErr (a nil return strands the
// claimed rows). remoteEnded marks it peer-originated so we won't echo an M_ERR
// at a peer that already closed.
func (s *Session) dpxSoftClose(d *dpxState, cause error) (drainErr error, fatal error) {
	if d.sendQuiescent() {
		return cause, nil
	}
	return nil, remoteEnded("peer closed with %d/%d files undelivered: %v",
		d.delivered, len(d.send), cause)
}

// dpxDrainAfterWriteError consumes what the reader still holds once our
// write has failed after a completed exchange: the peer's M_GOT for the
// file it took (so delivered counts it and it is not resent) and its
// M_EOB. Nothing is answered — the writer has exited on the error — so an
// M_FILE the peer opened in the meantime is ignored and stays the peer's to
// resend; a data frame likewise. The drain ends on the reader's own
// EOF/error, bounded by the post-EOB window like dpxConfirmInFlight, and
// resolves through dpxSoftClose: clean iff the send side is quiescent.
func (s *Session) dpxDrainAfterWriteError(d *dpxState, inboundCh chan inMsg, werr error) (drainErr error, fatal error) {
	if t := s.effectivePostEOBTimeout(); t > 0 {
		_ = s.conn.SetDeadline(time.Now().Add(t))
	}
	for m := range inboundCh {
		if m.err != nil {
			break
		}
		s.bytesIn += int64(m.wire)
		s.trace(DirIn, m.f, m.wire, false)
		if m.f.Command && (m.f.Type == M_GOT || m.f.Type == M_EOB) {
			_ = s.dpxHandleInbound(d, m.f)
		}
	}
	return s.dpxSoftClose(d, werr)
}

// dpxConfirmInFlight awaits a pending write's completion before a terminal
// return, so a file the peer ACKed just before the terminal frame is counted
// toward delivered (its writeDone confirms the file via dpxOnSent → tryAdvance)
// rather than being under-reported and needlessly resent. Bounded by an armed
// deadline so a wedged write can't hang the terminal path; a closed peer fails
// the write fast anyway. No-op when nothing is in flight.
//
// It RETURNS the write error (nil on success / no-op). The caller MUST act on a
// non-nil result: a failed write means the writer goroutine has already exited
// (dpxWriter returns on write error), so handing it any further frame — e.g. the
// readClosed ACK-flush's `outboundCh <- pendingOut` — would block the coordinator
// forever (no receiver, no deadline on a channel send). On a write failure the
// caller must therefore close out, not flush.
func (s *Session) dpxConfirmInFlight(d *dpxState, inFlight **Frame, writeDoneCh chan error) (writeErr error) {
	if *inFlight == nil {
		return nil
	}
	if t := s.effectivePostEOBTimeout(); t > 0 {
		_ = s.conn.SetDeadline(time.Now().Add(t))
	}
	writeErr = <-writeDoneCh
	if writeErr == nil {
		wire := frameWireSize(*inFlight)
		s.bytesOut += int64(wire)
		s.trace(DirOut, *inFlight, wire, false)
		s.dpxOnSent(d, *inFlight)
	}
	*inFlight = nil
	return writeErr
}

// dpxProduce returns the next frame to write, or nil if we must wait. Pure but
// for ONE step — at the end of batch 1's list it may ask the caller for more
// files (dpxRefill), which grows d.send and runs caller code. Otherwise it
// reads state and never mutates. Send POSITION (sentHeader/sendOff) is advanced
// in dpxOnHandoff at the moment the frame is HANDED to the writer (the
// `outCh <- pendingOut` rendezvous), not here and not on writeDone:
//   - advancing in produce would mark a chunk "sent" while it still sits in
//     pendingOut, so a stale matching M_GOT in that window could pass the
//     fully-sent guard and skip the unsent tail;
//   - advancing on writeDone would LAG the wire (the peer ACKs the instant it
//     receives the data, before our writeDone), wrongly dropping a valid ACK.
//
// Handoff is the correct point: sendOff==len exactly once every byte is in the
// writer, which necessarily precedes the peer receiving and ACKing it.
// Priority: pending acks, then the current outbound file, then the closing M_EOB.
func (s *Session) dpxProduce(d *dpxState) *Frame {
	if d.ackQueue.len() > 0 {
		return d.ackQueue.front() // peek; dpxOnSent pops + publishes on completion
	}
	if d.batchNum == 1 && d.sendIdx < len(d.send) {
		f := &d.send[d.sendIdx]
		if !d.sentHeader {
			// NR send: the FIRST header for an OPT-NR peer announces -1 and
			// withholds the body until the peer's M_GET (dpxHandleGet then clears
			// peerGaveGet's gate and points sendBase at the resume offset, so the
			// re-emitted header carries the real offset). Non-NR, or the corrected
			// post-M_GET header, uses sendBase (0 for a fresh send).
			off := int64(d.sendBase)
			if s.peerNR && !d.peerGaveGet {
				off = -1
			}
			return CmdFILE(f.Name, f.Len(), d.sendMtime[d.sendIdx], off)
		}
		if d.awaitingGet {
			return nil // NR: -1 announced; withhold the body until the peer's M_GET
		}
		if int64(d.sendOff) < f.Len() {
			return s.dpxChunk(d, f)
		}
		// Nothing to transmit for this header (a 0-byte file, or a resume the
		// peer requested at offset == size): send the zero-length data frame
		// that ends a file, or the peer never completes it. A peer whose
		// completion test lives only in its data-frame handler — binkd, and
		// so every binkd descendant — otherwise sits waiting until the
		// transfer timeout kills the whole session, measured. Ordinary files
		// skip this: their last non-empty chunk already completed the file,
		// so sendBase < len(Data).
		if int64(d.sendBase) >= f.Len() && !d.eofFrameSent {
			return NewDataFrame(nil)
		}
		return nil // fully sent; waiting for this file's M_GOT
	}
	if d.batchNum == 1 && !s.eobSent && !d.refillDone && s.dpxRefill(d) {
		return s.dpxProduce(d)
	}
	if d.sendQuiescent() && !s.eobSent {
		return CmdEOB()
	}
	return nil
}

// dpxRefill asks the caller's RefillFunc for the next page of the send
// list, at the one point it may grow: batch 1, every file so far
// processed, our M_EOB not yet produced. It reports whether files were
// appended. Not a batch restart: the mail goes in the SAME batch, so a
// peer sees one ordinary batch and no empty-batch exit is involved.
func (s *Session) dpxRefill(d *dpxState) bool {
	if s.refill == nil {
		d.refillDone = true
		return false
	}
	final := len(d.send)
	if s.ndSendActive() && d.ndUnproven != 0 && d.ndUnproven == d.delivered && final > 0 {
		// The last ACKed file is still uncommitted on an ND peer. The only
		// thing that can follow an unproven file without proving it is
		// nothing at all (a later file's ACK or M_SKIP is the proof), so
		// it is the last entry.
		final--
	}
	more := s.refill(final, append([]int(nil), d.skipped...))
	if len(more) == 0 {
		d.refillDone = true
		return false
	}
	s.logger.Debug("duplex: send list refilled", "files", len(more), "sent_so_far", len(d.send))
	for i := range more {
		d.send = append(d.send, more[i])
		d.sendMtime = append(d.sendMtime, sendFileMtime(more[i]))
	}
	return true
}

// dpxChunk returns the next data chunk of the current outbound file at
// d.sendOff: a slice of Data for an inline file, a fresh read at that
// offset from the streamed source otherwise. Reading at the offset each
// time (Seek, then a full read) keeps produce idempotent — a chunk
// produced twice after a discarded frame is the same bytes — and makes a
// resume or an M_SKIP re-send nothing special. A local open or read
// failure is recorded in d.sendErr and nil returned; the coordinator
// fails the session on it (dpxRunBatch), the way a socket error would,
// so the undelivered suffix requeues.
func (s *Session) dpxChunk(d *dpxState, f *FileToSend) *Frame {
	size := f.Len()
	end := int64(d.sendOff) + sendChunkSize
	if end > size {
		end = size
	}
	if f.Open == nil {
		return NewDataFrame(f.Data[d.sendOff:end])
	}
	if d.sendSrc == nil || d.sendSrcIdx != d.sendIdx {
		if d.sendSrc != nil {
			_ = d.sendSrc.Close()
			d.sendSrc = nil
		}
		src, err := f.Open()
		if err != nil {
			d.sendErr = fmt.Errorf("open %s: %w", f.Name, err)
			return nil
		}
		d.sendSrc, d.sendSrcIdx = src, d.sendIdx
	}
	if _, err := d.sendSrc.Seek(int64(d.sendOff), io.SeekStart); err != nil {
		d.sendErr = fmt.Errorf("seek %s to %d: %w", f.Name, d.sendOff, err)
		return nil
	}
	buf := make([]byte, end-int64(d.sendOff))
	if _, err := io.ReadFull(d.sendSrc, buf); err != nil {
		d.sendErr = fmt.Errorf("read %s at %d: %w", f.Name, d.sendOff, err)
		return nil
	}
	return NewDataFrame(buf)
}

// dpxCloseSource releases the streamed source, if one is open.
func (d *dpxState) dpxCloseSource() {
	if d.sendSrc != nil {
		_ = d.sendSrc.Close()
		d.sendSrc = nil
	}
}

// dpxOnHandoff advances the handed-to-writer position at the instant a frame is
// handed to the writer (it is now committed to go on the wire, ahead of any peer
// ACK). See dpxProduce for why this is the correct point — not produce, not
// writeDone.
func (s *Session) dpxOnHandoff(d *dpxState, f *Frame) {
	if !f.Command {
		if len(f.Data) == 0 {
			// The file-terminating empty frame (dpxProduce). It carries no
			// bytes, so it advances no position — it must only be sent once,
			// or we would loop producing it forever.
			d.eofFrameSent = true
			return
		}
		d.sendOff += len(f.Data)
		return
	}
	if f.Type == M_FILE {
		d.sentHeader = true
		d.outboundThisBatch++ // tally for the §3 empty-exchange detector
		// NR: the -1 announce just went to the writer — withhold the body until
		// the peer's M_GET. The corrected post-M_GET header (peerGaveGet set) does
		// NOT re-enter the wait. (A re-emitted header double-counts outboundThisBatch
		// for one file; harmless — the §3 detector only cares whether it is > 0.)
		if s.peerNR && !d.peerGaveGet {
			d.awaitingGet = true
		}
	}
}

// dpxOnSent advances the write-CONFIRMED state after a frame has actually
// reached the wire (the handed-to-writer position advanced earlier in
// dpxOnHandoff). A DATA chunk advances confirmedOff and a header sets
// headerConfirmed — both gate the delivered prefix via dpxTryAdvanceDelivered,
// so a file counts as delivered only once fully ACKed AND fully written. M_EOB
// sets eobSent (the local-error M_ERR must not suppress M_ERR for an EOB that never went out); an
// ack frame pops the queue and publishes its file (publish only once its
// M_GOT is on the wire).
func (s *Session) dpxOnSent(d *dpxState, f *Frame) {
	if f == d.staleFrame {
		// A position frame (data chunk / M_FILE header) whose send position a
		// subsequent M_SKIP or M_GET reset invalidated while it was in flight.
		// Its bytes went on the wire (the peer discards them), but confirming
		// it must NOT advance the NEW position's trackers — a stale data
		// chunk's length would inflate confirmedOff past bytes actually
		// resent, and a stale header's confirm would mark the corrected
		// header confirmed before its own writeDone.
		d.staleFrame = nil
		return
	}
	if !f.Command {
		// Our own outbound data chunk confirmed on the wire — advance the
		// write-confirmed position and maybe complete a deferred M_GOT.
		d.confirmedOff += len(f.Data)
		s.fileProgress(false, int64(len(f.Data)))
		s.dpxTryAdvanceDelivered(d)
		return
	}
	switch f.Type {
	case M_FILE:
		d.headerConfirmed = true
		s.dpxTryAdvanceDelivered(d)
	case M_EOB:
		s.eobSent = true
	case M_GOT, M_SKIP, M_GET:
		if d.ackQueue.len() > 0 {
			ack, _ := d.ackQueue.pop() // the ack we just sent (FIFO)
			// Publish the received file ONLY now that its M_GOT is on the
			// wire — never before (a pre-ACK failure must leave it unpublished
			// so the peer resends rather than us dupe-publishing).
			if ack.file != nil {
				d.received = append(d.received, *ack.file)
				// Completion pairing: the accepted offer is terminal only
				// now, with its ACK confirmed on the wire (an unsent ack at
				// teardown fires FileFailed there instead).
				s.fileResult(ack.file.Name, ack.file.Size, ack.file.Timestamp, FileCompleted)
			}
		}
	}
}

// dpxHandleInbound dispatches one inbound frame, advancing the receive side and
// matching ACKs for our outbound files.
func (s *Session) dpxHandleInbound(d *dpxState, f *Frame) error {
	if !f.Command {
		return s.dpxFeedData(d, f.Data)
	}
	switch f.Type {
	case M_FILE:
		return s.dpxStartInbound(d, f)
	case M_GOT:
		s.dpxMatchGot(d, f)
		return nil
	case M_SKIP:
		// An M_SKIP MATCHING the inbound file we asked to resume (via M_GET) is the
		// peer declining to resend it this session — finalize as skipped (the
		// partial stays on disk for a later resume), don't hang. Checked BEFORE the
		// outbound match so an inbound decline isn't mistaken for a skip of our own
		// file (the legacy reconcileOffset disambiguation).
		if d.inFile != nil && d.inFile.awaitingResend {
			in := d.inFile
			if n, sz, t, perr := ParseGOT(f.Data); perr == nil && n == in.name && sz == in.size && t == in.timestamp {
				s.logger.Info("duplex: peer skipped inbound file after our M_GET", "name", in.name)
				_ = in.sink.Close() // keep any partial on disk for a later resume
				d.inFile = nil
				// Completion pairing: the offer was accepted, so its claim must be
				// released here — the peer ended it without a verdict of its
				// own, and the teardown sweep can no longer see it.
				s.fileResult(in.name, in.size, in.timestamp, FileAbandoned)
				return nil
			}
		}
		// An M_SKIP MATCHING our current outbound is the peer declining THIS
		// file for THIS session. FTS-1026's skip is non-destructive ("close the
		// file, the sender keeps it"): the file goes back to the queue for a
		// later session while the REST of the batch continues — ending the
		// whole session here would let one persistently-skipped file
		// head-of-line-block every file behind it across polls. Record the
		// index for the caller's requeue accounting, advance to the next file,
		// and flag the position reset so a stale produced/in-flight frame of
		// the skipped file can't corrupt the next file's trackers.
		if d.batchNum == 1 && d.sendIdx < len(d.send) {
			cur := &d.send[d.sendIdx]
			if n, sz, t, perr := ParseGOT(f.Data); perr == nil && n == cur.Name &&
				sz == cur.Len() && t == d.sendMtime[d.sendIdx] {
				s.logger.Info("duplex: peer skipped our outbound file; deferring it and continuing",
					"name", cur.Name)
				// ND proof: answering THIS file's M_FILE means the peer
				// processed that header, which is what commits the previous
				// file it was holding.
				d.dpxNDProven()
				d.skipped = append(d.skipped, d.sendIdx)
				d.sendIdx++
				d.resetSendTrackers()
				d.sendReset = true
				return nil
			}
		}
		s.logger.Debug("duplex: ignoring foreign M_SKIP")
		return nil
	case M_GET:
		// NR/resume request for OUR outbound file.
		return s.dpxHandleGet(d, f)
	case M_EOB:
		// A peer may answer our M_GET by ENDING the batch instead of resending
		// (corrected M_FILE / DATA / M_SKIP). Abandon the resume — release the sink
		// (a persistent partial keeps its bytes on disk for a later session) and
		// clear the inbound slot — so batch completion's `d.inFile == nil` gate can
		// pass; otherwise we would block until the transfer timeout. Mirrors legacy
		// reconcileOffset parking a foreign M_EOB and returning sinkHandoff so the
		// outer loop closes the batch.
		if d.inFile != nil && d.inFile.awaitingResend {
			in := d.inFile
			s.logger.Info("duplex: peer sent M_EOB while we awaited a resend; abandoning resume",
				"name", in.name)
			_ = in.sink.Close()
			d.inFile = nil
			// Completion pairing: same as the matching-M_SKIP path — release the
			// accepted offer's claim before the slot is cleared.
			s.fileResult(in.name, in.size, in.timestamp, FileAbandoned)
		}
		// ND proof: the peer only opens a RESTART batch
		// after reading our batch-1 M_EOB, and that M_EOB is what commits
		// every file it was holding. So its M_EOB in batch >= 2 proves the
		// commit — binkd's own "двойной EOB" argument (nd-mode-ru.txt §3).
		// Batch 1's dual EOB proves nothing: the peer may have sent its own
		// before ours arrived.
		if d.batchNum > 1 {
			d.dpxNDProven()
		}
		s.eobRecv = true
		return nil
	case M_BSY:
		// FTS-1026: M_BSY at any time → clean busy-abort. remoteEnded so we
		// don't echo an M_ERR back at a peer that already ended the session.
		return remoteEnded("remote busy: %s", string(f.Data))
	case M_ERR:
		return remoteEnded("server error: %s", string(f.Data))
	case M_NUL:
		key, value := ParseNUL(f.Data)
		s.parseNUL(key, value)
		return nil
	default:
		s.logger.Debug("duplex: unexpected frame", "type", FrameTypeName(f.Type))
		return nil
	}
}

// dpxStartInbound begins receiving a peer-offered file (the M_FILE just arrived),
// or resolves a corrected resend for a file currently awaiting our M_GET.
func (s *Session) dpxStartInbound(d *dpxState, f *Frame) error {
	name, size, timestamp, offset, err := ParseFILE(f.Data)
	overflow := errors.Is(err, ErrFILEOverflow)
	if err != nil && !overflow {
		return err
	}

	// Any parsed M_FILE is batch activity in the peer's own accounting
	// (command frames, not delivered files), so latch BOTH facts before the
	// accept/refuse verdict below: the per-batch flag keeps a refused-only
	// batch from reading as empty, and the session-wide latch feeds the
	// caller's courtesy-batch decision (InboundFileActivity).
	d.inboundOfferThisBatch = true
	s.inboundOfferSeen = true

	if d.inFile != nil {
		in := d.inFile
		// The corrected M_FILE resend for the file we asked the peer to resume.
		if !overflow && in.awaitingResend && name == in.name && size == in.size && timestamp == in.timestamp {
			return s.dpxResendHeader(d, offset)
		}
	}
	// One more offered file (the resend above is the same file again).
	if lerr := s.countInboundOffer(); lerr != nil {
		s.logger.Warn("duplex: ending the session: the peer offered more files than one session takes",
			"limit", s.maxInboundFiles, "remote", strings.Join(s.remoteInfo.Addresses, ","))
		return lerr
	}
	if d.inFile != nil {
		in := d.inFile
		// A DIFFERENT file's M_FILE arrived. If we were awaiting a resend,
		// legacy parks it for the outer loop and abandons the resume (the
		// partial stays on disk); here the coordinator already has the frame,
		// so we release the awaiting sink (keeping its bytes) and start the
		// new file now.
		//
		// If instead a receive was still IN PROGRESS, the peer has
		// interrupted it. binkd calls that an interrupted receive
		// (close_partial) and carries on; erroring out instead costs us the
		// session and every file behind it. It is a normal event: a sender
		// that abandons a file mid-stream reaches it, and so does binkd
		// answering an ND status re-offer it can no longer satisfy — it sends
		// the corrected M_FILE, then simply moves on to the next file ("file
		// transfer interrupted", nd-mode-ru.txt §3). Whatever bytes we hold
		// stay on disk for a later resume when the sink is a persistent
		// partial.
		if in.awaitingResend {
			s.logger.Info("duplex: new file while awaiting resend; abandoning resume",
				"awaiting", in.name, "new", name)
		} else {
			s.logger.Warn("duplex: peer interrupted a receive with a new file",
				"interrupted", in.name, "have", in.written, "size", in.size, "new", name)
		}
		s.fileResult(in.name, in.size, in.timestamp, FileAbandoned)
		_ = in.sink.Close()
		d.inFile = nil
	}

	if overflow {
		// FTS-1026: "skip file if overflow" — AFTER the block above has
		// abandoned any file that was mid-body (Table 4: a new M_FILE
		// ends the receive in progress first), or the skipped file's
		// data would be appended to that one and acknowledged as it.
		s.logger.Warn("duplex: declining a file whose M_FILE numbers overflow", "error", err)
		d.queueAck(skipFrameForOverflow(f.Data))
		return nil
	}

	s.logger.Info("receiving file", "name", name, "size", size, "offset", offset)

	switch decision, _ := s.classifyInboundHeader(name, size, timestamp); decision {
	case inboundAckDrop:
		// M_GOT commits the file from the peer's outbound; we publish nothing.
		d.queueAck(CmdGOT(name, size, timestamp))
		return nil
	case inboundDecline:
		// non-destructive decline: M_SKIP, the peer keeps it for later.
		d.queueAck(CmdSKIP(name, size, timestamp))
		return nil
	}

	sink, have, persistent, err := s.openSink(name, size, timestamp)
	if err != nil {
		// A configured spool dir could not back the sink. Decline this file
		// (M_SKIP, the peer keeps it for later) rather than buffering it whole in
		// RAM — strictly less destructive than aborting, matching the duplex
		// resume-not-supported path. The peer reoffers it on a later session.
		s.logger.Warn("duplex: receive sink unavailable; declining file before ACK",
			"name", name, "size", size, "error", err)
		s.fileResult(name, size, timestamp, FileDeclined)
		d.queueAck(CmdSKIP(name, size, timestamp))
		return nil
	}

	// No-store path: a positive resume offset we cannot satisfy without a partial
	// → non-destructive decline (M_SKIP, the peer keeps the file). The -1 NR
	// sentinel still flows to the M_GET(0) conformance path below. (Legacy aborts
	// the session here; the duplex engine declines this one file and continues —
	// strictly less destructive, and the peer simply reoffers from 0 next time.)
	if !persistent && offset > 0 {
		_ = sink.Close()
		s.logger.Warn("duplex: file resume not supported without partial store; declining",
			"name", name, "announced", offset)
		s.fileResult(name, size, timestamp, FileDeclined)
		d.queueAck(CmdSKIP(name, size, timestamp))
		return nil
	}

	// offset == have (and not the -1 NR sentinel): no negotiation — receive from
	// here (the common 0/0 fresh case, or a peer correctly resumed at our offset).
	if offset == have {
		d.inFile = &dpxInbound{name: name, size: size, timestamp: timestamp, sink: sink, written: have}
		s.guardCountSink(name, size, timestamp, persistent)
		if d.inFile.written >= size {
			return s.dpxFinishInbound(d) // 0-byte file, or already complete
		}
		return nil
	}

	// Offset negotiation (announced != have, or the -1 NR sentinel): ask the peer
	// to resend from `have` and enter the await-resend state. Every reconcileOffset
	// branch is then resolved by the coordinator dispatching the peer's next
	// frame(s) — a corrected M_FILE (dpxResendHeader), a DATA frame (the peer
	// ignored M_GET; dpxFeedData), a matching M_SKIP (dpxHandleInbound), or foreign
	// control / a different file (their own handlers) — with no s.pending.
	d.inFile = &dpxInbound{
		name: name, size: size, timestamp: timestamp, sink: sink, written: have,
		awaitingResend: true, requested: have, announced: offset,
	}
	s.guardCountSink(name, size, timestamp, persistent)
	d.queueAck(CmdGET(name, size, timestamp, have))
	return nil
}

// dpxResendHeader resolves the corrected M_FILE the peer sent in answer to our
// M_GET(requested): truncate the sink to the named offset and resume from there
// (or finish if we already hold the whole file). Mirrors reconcileOffset's
// post-M_GET M_FILE branch. A repeated -1, or an offset beyond what we asked for,
// is a protocol violation → a local error (the M_ERR is emitted on return).
func (s *Session) dpxResendHeader(d *dpxState, off int64) error {
	in := d.inFile
	if off < 0 {
		return fmt.Errorf("peer repeated -1 offset request for %q", in.name)
	}
	if off > in.requested {
		return fmt.Errorf("peer resend offset %d beyond requested %d for %q", off, in.requested, in.name)
	}
	if off != in.requested { // off < what we hold → trim down to the agreed point
		if err := in.sink.TruncateTo(off); err != nil {
			return fmt.Errorf("truncate partial to %d: %w", off, err)
		}
	}
	in.written = off
	in.awaitingResend = false
	s.logger.Info("duplex: resuming receive after M_GET", "name", in.name, "from", off, "size", in.size)
	if in.written >= in.size {
		return s.dpxFinishInbound(d) // the peer had nothing left to send (off == size)
	}
	return nil
}

// dpxFeedData writes one inbound data frame into the current sink, finishing the
// file once its full size has arrived.
func (s *Session) dpxFeedData(d *dpxState, data []byte) error {
	if d.inFile == nil {
		s.logger.Debug("duplex: stray data frame outside a file; ignoring", "size", len(data))
		return nil
	}
	in := d.inFile
	// A data frame while awaiting our M_GET resend means the peer IGNORED M_GET and
	// is streaming from its ORIGINALLY announced offset (our own pre-1.1 sender
	// writes a whole file before reading responses). Realign to that offset and
	// switch to normal receiving. Mirrors reconcileOffset's "!frame.Command" branch.
	if in.awaitingResend {
		switch {
		case in.announced < 0:
			// An NR (-1) peer MUST wait for our M_GET and resend a corrected M_FILE;
			// headerless data has no known start position.
			return fmt.Errorf("peer streamed data after -1 M_GET for %q", in.name)
		case in.announced > in.requested:
			return fmt.Errorf("peer streamed from offset %d beyond requested %d for %q",
				in.announced, in.requested, in.name)
		}
		if err := in.sink.TruncateTo(in.announced); err != nil {
			return fmt.Errorf("truncate partial to %d: %w", in.announced, err)
		}
		in.written = in.announced
		in.awaitingResend = false
		s.logger.Info("duplex: peer ignored M_GET, receiving from announced offset",
			"name", in.name, "from", in.announced)
		// fall through to write this first data frame
	}
	n, werr := in.sink.Write(data)
	if werr != nil {
		s.fileResult(in.name, in.size, in.timestamp, FileFailed)
		d.inFile = nil
		_ = in.sink.Close()
		return fmt.Errorf("write file data: %w", werr)
	}
	in.written += int64(n)
	s.fileProgress(true, int64(n))
	if in.written >= in.size {
		return s.dpxFinishInbound(d)
	}
	return nil
}

// dpxFinishInbound finalizes the current inbound file: size check, finalize,
// queue its M_GOT, and either publish it (append to received) or — for a TIC
// whose payload the operator refuses — drop it after acking. Mirrors
// receiveFile's tail.
func (s *Session) dpxFinishInbound(d *dpxState) error {
	in := d.inFile
	d.inFile = nil
	defer in.sink.Close()

	if in.written != in.size {
		s.fileResult(in.name, in.size, in.timestamp, FileFailed)
		return fmt.Errorf("file size mismatch: got %d, expected %d", in.written, in.size)
	}
	data, path, ferr := in.sink.Finalize()
	if ferr != nil {
		s.fileResult(in.name, in.size, in.timestamp, FileFailed)
		return fmt.Errorf("finalize received file %q: %w", in.name, ferr)
	}

	got := CmdGOT(in.name, in.size, in.timestamp)

	// TIC-aware pairing. Inspect the TIC's File: field; if the
	// operator's refuse list targets the referenced payload, ACK the TIC (the
	// body is already on the wire; not acking would make the peer reoffer it) but
	// do NOT publish it, and remember the payload names so the next M_FILE for it
	// is refused. Control-only ack (no publish).
	if isTICName(in.name) {
		if matched, names, hit := s.matchReceivedTIC(data, path); hit {
			s.logger.Info("refusing inbound TIC (referenced payload matches refuse pattern)",
				"name", in.name, "size", in.size, "payload", matched)
			for _, n := range names {
				s.rememberRefusedPayload(n)
			}
			removeHandoff(path)
			// Bytes landed then were locally dropped — capacity-wise the
			// receive happened (Completed at drop time; the queued ack
			// carries no file, so teardown never double-fires it).
			s.fileResult(in.name, in.size, in.timestamp, FileCompleted)
			d.queueAck(got) // ack, but deliberately not published
			return nil
		}
	}

	// Durably stage a message-toss file (PKT/bundle) into the receive journal
	// BEFORE its M_GOT is queued, so a crash between the ACK reaching the wire
	// and message storage can replay it locally (the peer drops it on M_GOT). A
	// staging failure aborts the session (M_ERR is emitted on the returned error)
	// so the peer keeps the file. File echoes / a disabled journal pass through.
	data, path, jerr := s.stageReceivedFile(in.name, in.size, in.timestamp, data, path)
	if jerr != nil {
		removeHandoff(path)
		s.fileResult(in.name, in.size, in.timestamp, FileFailed)
		return fmt.Errorf("journal stage %q: %w", in.name, jerr)
	}

	s.logger.Info("file received", "name", in.name, "size", in.size)
	// publish-after-ACK contract: queue the M_GOT carrying the finalized file. It is appended to
	// `received` (and thus published by the caller) only after this M_GOT reaches
	// the wire — never before (dpxAck / dpxOnSent).
	d.queueAckPublish(got, ReceivedFile{
		Name:      in.name,
		Data:      data,
		Path:      path,
		Size:      in.size,
		Timestamp: in.timestamp,
	})
	return nil
}

// dpxMatchGot records that a matching M_GOT for the current outbound file has
// arrived. It does NOT itself advance the delivered prefix — that happens in
// dpxTryAdvanceDelivered only once the file's writes are ALSO confirmed on the
// wire, so a premature/stale ACK can never report a file delivered ahead of a
// failing write. Stale/foreign ACKs are ignored (matched on all three fields).
func (s *Session) dpxMatchGot(d *dpxState, f *Frame) {
	if d.batchNum != 1 || d.sendIdx >= len(d.send) {
		return
	}
	name, gotSize, gotTime, perr := ParseGOT(f.Data)
	cur := &d.send[d.sendIdx]
	if perr != nil || name != cur.Name || gotSize != cur.Len() || gotTime != d.sendMtime[d.sendIdx] {
		s.logger.Warn("duplex: ignoring stale/foreign M_GOT",
			"got_name", name, "got_size", gotSize, "expected_name", cur.Name)
		return
	}
	// An M_GOT answering our NR "-1" announce, before any body was streamed,
	// is NOT premature: it is how a receiver that ALREADY HOLDS the file says
	// so (binkd answers this way) instead of sending
	// M_GET. Treating it as premature leaves us waiting for an M_GET that
	// never comes — the session dies at the transfer timeout and does so
	// again on every retry, until the peer's tosser clears its inbound. This
	// is the shape a resend after a lost ACK always takes, so it is on the
	// path this whole change exists to fix.
	answeredAnnounce := d.awaitingGet && d.sendOff == d.sendBase
	// Otherwise reject an ACK that arrives before every byte has even been
	// HANDED to the writer (sendOff advances in dpxOnHandoff): a clearly
	// premature ACK that could skip a multi-chunk tail.
	if !d.sentHeader || (!answeredAnnounce && (d.awaitingGet || int64(d.sendOff) < cur.Len())) {
		s.logger.Warn("duplex: ignoring premature M_GOT (file not fully handed to writer)",
			"name", cur.Name, "sendOff", d.sendOff, "size", cur.Len())
		return
	}
	if answeredAnnounce {
		s.logger.Info("duplex: peer already holds the file; ACKed our offset announce",
			"name", cur.Name, "size", cur.Len())
		d.ackedNoBody = true
	}
	d.gotMatched = true
	// ND proof: this ACK answers a LATER file than any outstanding one (the
	// outstanding file is always one the send position has already passed),
	// so the peer has processed our next M_FILE and committed it.
	d.dpxNDProven()
	s.dpxTryAdvanceDelivered(d)
}

// dpxHandleGet answers the peer's M_GET resume request for OUR current outbound
// file. Two cases share the same repositioning:
//
//   - NR send (FTS-1028): we announced offset -1 and withheld the body
//     (awaitingGet); the peer's M_GET names the resume offset.
//   - Plain-mode resume (FTS-1026): the peer holds a partial from an earlier
//     broken session and answers our eager M_FILE(0) — possibly mid-stream,
//     possibly after we finished streaming — with M_GET(off). The spec says an
//     M_GET "MUST force" sending from the specified offset, and the peer
//     discards data until the corrected M_FILE arrives, so ignoring it (the
//     old behaviour) retransfers whole files on flaky links at best and stalls
//     the session at worst.
//
// Either way: point the send position at the requested offset, re-emit a
// corrected M_FILE(off), and stream from there (dpxProduce). A foreign M_GET
// (name/size/time mismatch) is ignored; an out-of-range offset is a protocol
// violation → a local error (the M_ERR is emitted on return).
func (s *Session) dpxHandleGet(d *dpxState, f *Frame) error {
	if d.batchNum != 1 || d.sendIdx >= len(d.send) {
		s.logger.Debug("duplex: ignoring M_GET (no outbound file in progress)")
		return nil
	}
	cur := &d.send[d.sendIdx]
	name, getSize, getTime, off, perr := ParseGET(f.Data)
	if perr != nil {
		s.logger.Warn("duplex: ignoring malformed M_GET", "error", perr, "expected", cur.Name)
		return nil
	}
	if name != cur.Name || getSize != cur.Len() || getTime != d.sendMtime[d.sendIdx] {
		s.logger.Debug("duplex: ignoring foreign M_GET", "get_name", name, "expected", cur.Name)
		return nil
	}
	if off < 0 || off > cur.Len() {
		return fmt.Errorf("M_GET offset %d out of range for %q (size %d)", off, cur.Name, cur.Len())
	}
	// Bound repositions per file: a legitimate resume names its offset once.
	// A peer that keeps re-GETting the same file would otherwise restream it
	// forever — and because each honoured M_GET rearms the idle deadline
	// (dpxArmDeadline), TransferTimeout never fires. Past the cap, ignore the
	// M_GET (do NOT error the session — a merely-flaky peer keeps its partial
	// and the stream in progress continues to completion).
	if d.getRepos >= maxGetRepositions {
		s.logger.Warn("duplex: ignoring M_GET past reposition cap for this file",
			"name", cur.Name, "cap", maxGetRepositions)
		return nil
	}
	d.getRepos++
	// ND proof: an M_GET is an answer to THIS file's M_FILE, so the peer has
	// processed that header and committed whatever it was holding before it.
	d.dpxNDProven()
	if d.awaitingGet {
		s.logger.Info("duplex NR resume: peer requested offset", "name", cur.Name, "offset", off)
	} else {
		s.logger.Info("duplex resume: peer M_GET repositions current file",
			"name", cur.Name, "offset", off, "streamed", d.sendOff)
	}
	// Reposition: clear any NR wait, gate the corrected header at `off`, and
	// re-emit it (sentHeader=false → dpxProduce sends CmdFILE(..., off) then the
	// body from off). Seed BOTH positions at off so the delivered-prefix
	// invariant holds — confirmedOff climbs off→len over the resent [off:len]
	// bytes (== len(Data)).
	//
	// CRUCIAL: clear headerConfirmed too. An earlier header's writeDone may
	// already have set it, but the CORRECTED M_FILE(off) has not yet reached the
	// wire. Leaving it set would let dpxTryAdvanceDelivered fire before the
	// corrected header's writeDone whenever there is no data to gate on — off ==
	// size (the peer holds the whole file) or a zero-byte file, where
	// confirmedOff == len immediately — advancing `delivered` for a header that
	// might still fail to send. Resetting it makes the corrected header's own
	// writeDone the gate, preserving the confirmed-write invariant.
	//
	// sendReset makes the coordinator discard/neutralise any frame produced for
	// the OLD position (a mid-stream data chunk, or a not-yet-confirmed header)
	// so its handoff/writeDone can't corrupt the new position's trackers.
	d.awaitingGet = false
	d.peerGaveGet = true
	d.sentHeader = false
	d.headerConfirmed = false
	d.sendBase = int(off)
	d.sendOff = int(off)
	d.confirmedOff = int(off)
	// Re-arm the file terminator: the corrected header starts this file's
	// transmission over, so a terminator already sent belonged to the
	// previous one. Without this a second M_GET at offset == size would get
	// a header and no terminator, and a binkd-family peer would wait it out.
	d.eofFrameSent = false
	d.sendReset = true
	return nil
}

// dpxTryAdvanceDelivered advances the delivered prefix iff BOTH the peer's
// matching M_GOT has arrived AND the whole current file is CONFIRMED on the wire
// (header + every data byte's writeDone succeeded). Called from both dpxMatchGot
// (ACK side) and dpxOnSent (write-confirm side); whichever completes the pair
// triggers it. If a write fails before the file is fully confirmed, the prefix
// never advances, so a returned delivered count is always a truly-delivered
// prefix the caller may safely treat as final.
func (s *Session) dpxTryAdvanceDelivered(d *dpxState) {
	if d.batchNum != 1 || d.sendIdx >= len(d.send) {
		return
	}
	cur := &d.send[d.sendIdx]
	// ackedNoBody stands in for the bytes gate: the peer ACKed our announce
	// because it already holds the file, so no body was ever ours to confirm.
	// The header's own writeDone is still required.
	bytesConfirmed := d.ackedNoBody || int64(d.confirmedOff) >= cur.Len()
	if !d.gotMatched || !d.headerConfirmed || !bytesConfirmed {
		return
	}
	s.logger.Debug("file acked + confirmed", "name", cur.Name)
	d.delivered++
	if s.ndSendActive() {
		if d.ackedNoBody {
			// The peer answered our announce with M_GOT: it holds this file
			// COMMITTED in its inbound (it found it there), not parked
			// awaiting a rename. Nothing to prove.
			d.dpxNDProven()
		} else {
			// Under ND the peer is holding this file uncommitted until it
			// sees our next M_FILE or M_EOB. Until we observe proof that it
			// got that far, the file is ACKed but not delivered.
			d.dpxNDRecordUnproven()
		}
	}
	d.sendIdx++
	d.resetSendTrackers()
}

// dpxArmDeadline (re)sets the single coordinator-owned idle deadline, reset on
// every inbound frame and write completion (see dpxRunBatch). The reader has no
// fixed deadline of its own, so a slow-but-progressing transfer is never falsely
// failed. While our M_EOB is out we use the shorter post-EOB window (matching
// the legacy drain); otherwise the full transfer timeout.
func (s *Session) dpxArmDeadline(d *dpxState, everExchanged bool) {
	s.dpxArm(d, everExchanged, s.conn.SetDeadline)
}

// dpxArmReadDeadline and dpxArmWriteDeadline arm one direction with the
// same window dpxArmDeadline would choose.
func (s *Session) dpxArmReadDeadline(d *dpxState, everExchanged bool) {
	s.dpxArm(d, everExchanged, s.conn.SetReadDeadline)
}

func (s *Session) dpxArmWriteDeadline(d *dpxState, everExchanged bool) {
	s.dpxArm(d, everExchanged, s.conn.SetWriteDeadline)
}

func (s *Session) dpxArm(d *dpxState, everExchanged bool, set func(time.Time) error) {
	var dl time.Duration
	// The short post-EOB window applies ONLY when we are idle after a completed
	// exchange — i.e. a §3 restart batch waiting to see if the peer initiates
	// another batch (everExchanged + our EOB out + nothing in progress). While a
	// file is actively being received (inFile) or acks are pending, OR before the
	// first dual-EOB completes, use the full TransferTimeout so an active or
	// first-batch transfer is never starved by the shorter probe window.
	idleAfterExchange := everExchanged && s.eobSent && d.inFile == nil && d.ackQueue.len() == 0
	if idleAfterExchange {
		dl = s.effectivePostEOBTimeout()
	} else {
		dl = s.config.TransferTimeout
	}
	if dl > 0 {
		_ = set(time.Now().Add(dl))
	} else {
		// No timeout configured: CLEAR any prior deadline (the handshake's, or an
		// earlier regime's) so a stale deadline can't starve an active receive in
		// zero-timeout/debug configs. The coordinator owns the single deadline.
		_ = set(time.Time{})
	}
}

// dpxReader is the sole wire reader: it ships every frame (or a read error) to
// the coordinator, then exits on error/EOF or quit. It touches no session state.
func (s *Session) dpxReader(inboundCh chan inMsg, quit chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	// A panic here would end the process, not the session: hand it to
	// the coordinator as this session's read error instead.
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("binkp: reader goroutine panicked", "panic", r, "stack", string(debug.Stack()))
			select {
			case inboundCh <- inMsg{err: fmt.Errorf("binkp: reader panic: %v", r)}:
			case <-quit:
			}
		}
	}()
	for {
		f, wire, rerr := ReadFrameWire(s.conn)
		select {
		case inboundCh <- inMsg{f: f, wire: wire, err: rerr}:
		case <-quit:
			return
		}
		if rerr != nil {
			return
		}
	}
}

// dpxWriter is the sole wire writer: it writes each frame the coordinator hands
// it and reports completion (or the write error) on writeDoneCh. Blocking writes
// are fine — the reader keeps draining concurrently.
func (s *Session) dpxWriter(outboundCh chan *Frame, writeDoneCh chan error, quit chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()
	// As in dpxReader: a panic becomes this session's write error. The
	// stream may end inside a frame, so nothing more is framed onto it.
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("binkp: writer goroutine panicked", "panic", r, "stack", string(debug.Stack()))
			s.writeFailed = true
			select {
			case writeDoneCh <- fmt.Errorf("binkp: writer panic: %v", r):
			case <-quit:
			}
		}
	}()
	for {
		select {
		case fr := <-outboundCh:
			cw := countingConnWriter{w: s.conn}
			werr := WriteFrame(&cw, fr)
			if werr != nil && cw.n > 0 {
				// Read only after this goroutine is joined (sendTerminal
				// at teardown): the stream ends inside this frame.
				s.writeFailed = true
			}
			select {
			case writeDoneCh <- werr:
			case <-quit:
				return
			}
			if werr != nil {
				return
			}
		case <-quit:
			return
		}
	}
}
