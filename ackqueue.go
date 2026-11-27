package binkp

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// dpxAckMemBytes is how many bytes of unsent acknowledgements the
// coordinator holds in memory. Past it the rest waits in a session file
// (dpxAckQueue): the bound is on BYTES, not on a count, because one
// acknowledgement carries a file name of up to 32 KiB.
const dpxAckMemBytes = 256 << 10

// dpxAckOverhead is the fixed cost charged per queued acknowledgement,
// so a flood of tiny ones is bounded too.
const dpxAckOverhead = 128

// dpxAckFileBytes is how many bytes of acknowledgements may WAIT in the
// session file. The queue as a whole is bounded, not just its memory:
// an acknowledgement for a declined or skipped header stages no file,
// so nothing else admits it against the disk, and a peer that sends
// headers and never reads would otherwise write to the spool at its own
// line speed until the writer's deadline. Past it the session ends
// (ErrAckBacklog). It is far above any batch: at ~100 bytes per
// acknowledgement, more than half a million files nobody acknowledged.
const dpxAckFileBytes = 64 << 20

// ErrAckBacklog ends a session whose peer left more than
// dpxAckFileBytes of our acknowledgements unread.
var ErrAckBacklog = errors.New("binkp: the peer is not reading our acknowledgements")

// dpxAckQueue is the coordinator's FIFO of unsent acknowledgements.
//
// A peer that sends files and does not read (a strictly half-duplex
// sender does exactly that, legitimately, for a whole batch) makes this
// queue grow by one entry per file. The coordinator never stops READING
// because of it — reading and writing are independent, and a writer that
// makes no progress is ended by its own deadline — so the queue is
// bounded in memory instead: the first dpxAckMemBytes stay in RAM and
// everything behind them is appended to one session file, read back in
// order as the head drains.
//
// Only the coordinator goroutine touches it.
type dpxAckQueue struct {
	mem      []dpxAck
	memBytes int

	// dir is where the session file is created ("" = the OS temp dir).
	dir     string
	spill   *os.File
	rd, wr  int64 // read and write offsets in spill
	spilled int   // records in spill not yet read back
	// stash is the record at rd, decoded but not yet taken (it did not
	// fit): kept so a pop does not decode it again.
	stash     dpxAck
	stashSize int64
	hasStash  bool
	// err is the first failure of the session file. The coordinator ends
	// the session on it (see dpxRunBatch): an acknowledgement that cannot
	// be kept cannot be sent, and its file must not be published.
	err error
}

// spilledAck is one acknowledgement as it is written to the session file.
type spilledAck struct {
	Type    uint8
	Command bool
	Data    []byte
	File    *spilledFile `json:",omitempty"`
}

// spilledFile is a ReceivedFile with its strings as BYTES: a file name
// from the wire is not always UTF-8 (a legal \xHH escape decodes to any
// byte), and JSON would rewrite such a string — the file would come
// back under another name than the one it was accepted under.
type spilledFile struct {
	Name, Path []byte
	Data       []byte
	Size       int64
	Timestamp  int64
}

func dpxAckCost(a dpxAck) int {
	n := dpxAckOverhead + len(a.frame.Data)
	if a.file != nil {
		n += len(a.file.Name) + len(a.file.Path) + len(a.file.Data)
	}
	return n
}

func (q *dpxAckQueue) len() int { return len(q.mem) + q.spilled }

// front is the next acknowledgement to send, or nil. It stays queued
// until pop: the coordinator pops only once the frame is on the wire.
func (q *dpxAckQueue) front() *Frame {
	if len(q.mem) == 0 {
		return nil
	}
	return q.mem[0].frame
}

// push appends one acknowledgement. Order is kept across the two tiers:
// once anything waits in the session file, everything new goes behind it.
func (q *dpxAckQueue) push(a dpxAck) {
	cost := dpxAckCost(a)
	if q.spilled == 0 && (len(q.mem) == 0 || q.memBytes+cost <= dpxAckMemBytes) {
		q.mem = append(q.mem, a)
		q.memBytes += cost
		return
	}
	if err := q.writeSpill(a); err != nil {
		// Keep it in memory so teardown still finds its file, and let
		// the coordinator end the session.
		if q.err == nil {
			if errors.Is(err, ErrAckBacklog) {
				q.err = err
			} else {
				q.err = fmt.Errorf("binkp: acknowledgement queue file: %w", err)
			}
		}
		q.mem = append(q.mem, a)
		q.memBytes += cost
	}
}

// pop removes the head (it has been sent) and refills memory from the
// session file.
func (q *dpxAckQueue) pop() (dpxAck, bool) {
	if len(q.mem) == 0 {
		return dpxAck{}, false
	}
	a := q.mem[0]
	q.mem[0] = dpxAck{}
	q.mem = q.mem[1:]
	q.memBytes -= dpxAckCost(a)
	q.refill()
	return a, true
}

// refill reads acknowledgements back while they fit — always at least
// one when memory is empty, so the queue cannot stall on a large entry.
func (q *dpxAckQueue) refill() {
	for q.spilled > 0 && q.err == nil {
		if !q.hasStash {
			a, size, err := q.readSpill()
			if err != nil {
				q.err = fmt.Errorf("binkp: acknowledgement queue file: %w", err)
				return
			}
			q.stash, q.stashSize, q.hasStash = a, size, true
		}
		cost := dpxAckCost(q.stash)
		if len(q.mem) > 0 && q.memBytes+cost > dpxAckMemBytes {
			return // stays stashed; rd is advanced only below
		}
		q.rd += q.stashSize
		q.spilled--
		q.mem = append(q.mem, q.stash)
		q.memBytes += cost
		q.stash, q.hasStash = dpxAck{}, false
	}
	if q.spilled == 0 && q.wr > 0 && q.err == nil {
		// Caught up: start the file over rather than let it grow for the
		// whole session.
		if err := q.spill.Truncate(0); err == nil {
			q.rd, q.wr = 0, 0
		}
	}
}

func (q *dpxAckQueue) writeSpill(a dpxAck) error {
	if q.err != nil {
		return q.err
	}
	if q.spill == nil {
		// "recv-*.tmp": the receive journal's orphan sweep reaps one a
		// crash leaves behind, as it does a stranded receive temp.
		f, err := os.CreateTemp(q.dir, "recv-acks-*.tmp")
		if err != nil {
			return err
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return err
		}
		q.spill = f
	}
	rec0 := spilledAck{Type: a.frame.Type, Command: a.frame.Command, Data: a.frame.Data}
	if f := a.file; f != nil {
		rec0.File = &spilledFile{
			Name: []byte(f.Name), Path: []byte(f.Path), Data: f.Data,
			Size: f.Size, Timestamp: f.Timestamp,
		}
	}
	body, err := json.Marshal(rec0)
	if err != nil {
		return err
	}
	if q.wr-q.rd+int64(len(body)) > dpxAckFileBytes {
		return ErrAckBacklog
	}
	rec := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(rec, uint32(len(body)))
	copy(rec[4:], body)
	if _, err := q.spill.WriteAt(rec, q.wr); err != nil {
		return err
	}
	q.wr += int64(len(rec))
	q.spilled++
	return nil
}

// readSpill decodes the record at rd WITHOUT consuming it; the caller
// advances rd by the returned size.
func (q *dpxAckQueue) readSpill() (dpxAck, int64, error) {
	var hdr [4]byte
	if _, err := q.spill.ReadAt(hdr[:], q.rd); err != nil {
		return dpxAck{}, 0, err
	}
	n := int64(binary.BigEndian.Uint32(hdr[:]))
	if q.rd+4+n > q.wr {
		return dpxAck{}, 0, io.ErrUnexpectedEOF
	}
	body := make([]byte, n)
	if _, err := q.spill.ReadAt(body, q.rd+4); err != nil {
		return dpxAck{}, 0, err
	}
	var rec spilledAck
	if err := json.Unmarshal(body, &rec); err != nil {
		return dpxAck{}, 0, err
	}
	a := dpxAck{frame: &Frame{Type: rec.Type, Command: rec.Command, Data: rec.Data}}
	if f := rec.File; f != nil {
		a.file = &ReceivedFile{
			Name: string(f.Name), Path: string(f.Path), Data: f.Data,
			Size: f.Size, Timestamp: f.Timestamp,
		}
	}
	return a, 4 + n, nil
}

// drain hands every acknowledgement still queued — in memory and in the
// session file — to fn, in order, and empties the queue. Teardown uses
// it: each is an acknowledgement that was never sent.
func (q *dpxAckQueue) drain(fn func(dpxAck)) {
	for _, a := range q.mem {
		fn(a)
	}
	q.mem, q.memBytes = nil, 0
	q.stash, q.hasStash = dpxAck{}, false // it is the record at rd, read again below
	for q.spilled > 0 {
		a, size, err := q.readSpill()
		if err != nil {
			if q.err == nil {
				q.err = fmt.Errorf("binkp: acknowledgement queue file: %w", err)
			}
			break
		}
		q.rd += size
		q.spilled--
		fn(a)
	}
}

// close removes the session file. The queue must not be used after it.
func (q *dpxAckQueue) close() {
	if q.spill == nil {
		return
	}
	name := q.spill.Name()
	_ = q.spill.Close() // before the remove: an open handle blocks it on Windows
	_ = os.Remove(name)
	q.spill = nil
}
