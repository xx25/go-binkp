package binkp

// Intra-file resume negotiation: reconcileOffset aligns the peer's
// announced M_FILE offset with the bytes we already hold, driving the
// M_GET exchange that FTS-1026 / FTS-1028 (NR) prescribe.

import (
	"fmt"
	"time"
)

// sinkHandoff is reconcileOffset's sentinel "no file received here"
// return: a frame was parked in s.pending for the outer loop to dispatch.
// Real offsets are >= 0, so -1 is unambiguous.
const sinkHandoff int64 = -1

// reconcileOffset aligns the peer's announced offset with the bytes we
// already hold (`have`), negotiating with M_GET when they differ, and
// returns the byte offset from which receiveFile should stream the body.
// On return the sink holds exactly that many bytes.
//
// announced == have (and not the -1 NR sentinel): no negotiation — the
// peer is already at our position (the common 0/0 fresh case, or a
// correctly-resumed peer).
//
// Otherwise we send M_GET(name,size,time, have) and resolve the peer's
// next frame IN-FUNCTION — never returning to the outer loop, which
// discards out-of-transfer DATA:
//
//   - the corrected M_FILE resend for THIS file → truncate to its offset
//     and stream from there (FTS-1026 §M_GET);
//   - a DATA frame → the peer ignored M_GET and is streaming from its
//     announced offset (our own pre-1.1 sender writes the whole file
//     before reading responses); truncate to that offset, park the frame
//     for the body loop, and stream from there — no second M_GET, no wait
//     for the transfer deadline;
//   - a different file's M_FILE, or a foreign control frame (M_GOT/M_SKIP/
//     M_EOB/M_GET, e.g. the ACK for our own outbound file when an NR
//     request is interleaved into sendFileWithReceive) → parked in
//     s.pending; return sinkHandoff. Our M_GET still stands; the real
//     resend is received by whichever loop next reads it.
func (s *Session) reconcileOffset(name string, size, timestamp, announced, have int64, w PartialWriter) (int64, error) {
	if announced == have && announced >= 0 {
		return have, nil
	}

	if err := s.writeFrame(CmdGET(name, size, timestamp, have)); err != nil {
		return 0, fmt.Errorf("send M_GET: %w", err)
	}

	for {
		if s.config.TransferTimeout > 0 {
			_ = s.conn.SetReadDeadline(time.Now().Add(s.config.TransferTimeout))
		}

		frame, rerr := s.readFrame()
		if rerr != nil {
			return 0, fmt.Errorf("read after M_GET: %w", rerr)
		}

		if !frame.Command {
			// The peer ignored our M_GET and is streaming from its
			// originally announced offset.
			if announced < 0 {
				// NR (-1): a peer in NR mode must wait for our M_GET and
				// resend a corrected M_FILE; headerless data has no known
				// start position, so fail cleanly.
				_ = s.writeFrame(NewCommandFrame(M_ERR, []byte("data frame after M_GET for NR (-1) request")))
				return 0, fmt.Errorf("peer streamed data after -1 M_GET for %q", name)
			}
			if announced > have {
				_ = s.writeFrame(NewCommandFrame(M_ERR, []byte("data frame offset beyond held bytes")))
				return 0, fmt.Errorf("peer streamed from offset %d beyond held %d for %q", announced, have, name)
			}
			if err := w.TruncateTo(announced); err != nil {
				return 0, fmt.Errorf("truncate partial to %d: %w", announced, err)
			}
			s.pending = frame // the body loop writes this first data frame
			return announced, nil
		}

		switch frame.Type {
		case M_FILE:
			n2, sz2, t2, off2, perr := ParseFILE(frame.Data)
			if perr != nil {
				return 0, fmt.Errorf("parse M_FILE after M_GET: %w", perr)
			}
			if n2 != name || sz2 != size || t2 != timestamp {
				// A different file — hand it to the outer loop rather than
				// let it displace the requested resend.
				s.pending = frame
				return sinkHandoff, nil
			}
			if off2 == -1 {
				_ = s.writeFrame(NewCommandFrame(M_ERR, []byte("repeated -1 offset request")))
				return 0, fmt.Errorf("peer repeated -1 offset request for %q", name)
			}
			if off2 > have {
				_ = s.writeFrame(NewCommandFrame(M_ERR, []byte("resume offset beyond held bytes")))
				return 0, fmt.Errorf("peer resend offset %d beyond held %d for %q", off2, have, name)
			}
			if off2 != have {
				if err := w.TruncateTo(off2); err != nil {
					return 0, fmt.Errorf("truncate partial to %d: %w", off2, err)
				}
			}
			return off2, nil
		case M_SKIP:
			// An M_SKIP MATCHING this inbound file is the peer declining to
			// (re)send it this session (non-destructive postpone) in answer
			// to our M_GET. Consume it: no file is received, the partial
			// stays on disk for a later resume, and — crucially — we do NOT
			// park it, because sendFileWithReceive would otherwise mistake
			// it for a skip of our own interleaved OUTBOUND file. A
			// non-matching M_SKIP (e.g. our outbound being skipped) is
			// foreign — park it for the loop that owns that file.
			if sn, ss, st, perr := ParseGOT(frame.Data); perr == nil && sn == name && ss == size && st == timestamp {
				s.logger.Info("peer skipped inbound file after our M_GET", "name", name)
				return sinkHandoff, nil
			}
			s.pending = frame
			return sinkHandoff, nil
		case M_NUL:
			key, value := ParseNUL(frame.Data)
			s.parseNUL(key, value)
			continue
		case M_ERR:
			return 0, fmt.Errorf("remote error after M_GET: %s", string(frame.Data))
		default:
			// M_GOT / M_EOB / M_GET belong to an outer consumer.
			s.pending = frame
			return sinkHandoff, nil
		}
	}
}
