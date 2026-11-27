package binkp

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"time"
)

// PartialKey identifies one in-progress inbound file across sessions so
// an aborted transfer can resume from the bytes already on disk.
//
// Peer MUST be a stable resolved identity (a matched link ID / canonical
// 5D address) — never a raw socket IP, which is not stable across
// reconnects and can be shared by several callers behind one NAT.
// Anonymous / unresolved peers therefore get no PartialKey and no
// persistent resume (the Session simply never sets a peer key).
type PartialKey struct {
	Peer string // resolved link ID / canonical 5D address
	Name string // announced filename
	Size int64  // announced size in bytes
	Time int64  // announced unixtime
}

// PartialStore persists partially-received files between sessions. An
// implementation maps each distinct (Peer, Name, Size, Time) tuple to a
// distinct backing file and serialises concurrent opens of the same key.
//
// The Session holds a single PartialStore (from SessionConfig) and only
// consults it once a peer key has been set via SetPeerKey; a nil store or
// an absent peer key falls back to an in-RAM, no-resume receive.
type PartialStore interface {
	// Open returns a writer positioned to append past any bytes already
	// held for key, plus have = those bytes. A corrupt or oversized
	// partial (have > Size) is discarded and have == 0 is returned. The
	// returned writer holds an exclusive lock on the backing file until
	// Close or Finalize; an Open contending for a locked key returns an
	// error (the caller degrades to a non-resumed receive).
	Open(key PartialKey) (w PartialWriter, have int64, err error)
}

// PartialPreempter is an optional PartialStore capability: the TAKEOVER of
// a busy key from a holder in this process. A peer that opens a new
// session and re-offers a file has given up on the session that holds the
// file's partial — but that session is parked on a read until its own
// timeout (120 s), and every re-offer before then would find the key
// locked and restart from byte 0 — a peer re-dialling every ~35 s through
// a stalling path can retry one small bundle dozens of times, never
// resuming.
type PartialPreempter interface {
	// Preempt asks the in-process holder of key to let go and waits up to
	// wait for the key to come free. It reports whether a holder was
	// asked; false means none is known here (another process, or the key
	// is free), and the caller degrades as before.
	Preempt(key PartialKey, wait time.Duration) bool
}

// PartialPreemptible is the writer-side half: the Session hands the
// writer the function that ends the session holding it.
type PartialPreemptible interface {
	OnPreempt(func())
}

// PartialPeeker is the optional NON-LOCKING preflight on a
// PartialStore: how many bytes a resumable
// partial already holds for key, without taking the exclusive lock
// Open does. An admission policy consults it BEFORE the accept
// decision so a resume-aware reservation can subtract held bytes —
// AcceptFile runs before openSink, so the locked `have` is not yet
// known there. The peek→open race (a GC sweeping the partial in
// between) is benign in the safe direction: the reservation
// over-reserves by the vanished bytes and the release returns them.
// Stores that cannot peek simply don't implement it (held = 0).
type PartialPeeker interface {
	Peek(key PartialKey) (held int64)
}

// PartialWriter is the receive-side sink for one file: a persistent
// partial from a PartialStore, or the in-RAM ramSink fallback. receiveFile
// streams data frames into it regardless of which.
type PartialWriter interface {
	// Write appends a data-frame payload at the current position.
	Write(p []byte) (int, error)
	// TruncateTo trims the sink to exactly n bytes and repositions writes
	// to continue from n — used when the negotiated resume offset is at or
	// below what we already hold.
	TruncateTo(n int64) error
	// Finalize completes the file and hands it off, returning EITHER its
	// bytes OR a filesystem path (exactly one is non-empty):
	//   - the in-RAM sink returns (data, "") — it has no backing file;
	//   - a persistent sink returns (nil, path) — it renames its backing
	//     file to a completed location and returns that path WITHOUT
	//     reading it, so a large file echo never materialises in RAM.
	//     The caller owns the returned file:
	//     it must move or remove it.
	// After Finalize the writer is spent; Close is a no-op.
	Finalize() (data []byte, path string, err error)
	// Close releases the sink WITHOUT finalising — a persistent partial
	// keeps its bytes on disk for a later resume. Idempotent and safe to
	// call after Finalize.
	Close() error
}

// ramSink is the in-RAM PartialWriter used when no PartialStore is wired
// (or it could not open the key). It never persists, so a transfer
// interrupted on this path simply restarts next session — exactly the
// pre-resume behaviour.
type ramSink struct {
	buf bytes.Buffer
}

func (r *ramSink) Write(p []byte) (int, error) { return r.buf.Write(p) }

func (r *ramSink) TruncateTo(n int64) error {
	if n < 0 || n > int64(r.buf.Len()) {
		return fmt.Errorf("ramSink: truncate to %d out of range (len %d)", n, r.buf.Len())
	}
	keep := append([]byte(nil), r.buf.Bytes()[:n]...)
	r.buf.Reset()
	r.buf.Write(keep)
	return nil
}

func (r *ramSink) Finalize() ([]byte, string, error) { return r.buf.Bytes(), "", nil }

func (r *ramSink) Close() error { return nil }

// fileSink is the disk-backed PartialWriter used when a ReceiveSpoolDir is
// configured but no persistent partial applies (an anonymous/unkeyed peer, or a
// PartialStore that could not open the key). It streams the body straight to a
// temp file, so a single large file never sits in RAM regardless of peer
// identity — closing the receive-side memory hole that ramSink left open for
// every caller without a stable peer key. It is single-session (no cross-session
// resume): it reports persistent == false via openSink so a resume request is
// still declined, and on any non-finalized Close it removes its temp. On
// Finalize it hands off the path WITHOUT reading it (like a persistent sink), so
// the journal stages it by streaming from disk and a file echo is moved, never
// materialised in RAM.
type fileSink struct {
	f         *os.File
	path      string
	pos       int64
	finalized bool
}

// newFileSink creates a fresh 0600 temp file in dir (inbound bytes carry
// private netmail + cleartext PKT passwords). The "recv-*.tmp" name lets the
// journal's orphan GC reap a temp stranded by a crash mid-receive.
func newFileSink(dir string) (*fileSink, error) {
	f, err := os.CreateTemp(dir, "recv-*.tmp")
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	return &fileSink{f: f, path: f.Name()}, nil
}

func (s *fileSink) Write(p []byte) (int, error) {
	n, err := s.f.Write(p)
	s.pos += int64(n)
	return n, err
}

func (s *fileSink) TruncateTo(n int64) error {
	if n < 0 || n > s.pos {
		return fmt.Errorf("fileSink: truncate to %d out of range (len %d)", n, s.pos)
	}
	if err := s.f.Truncate(n); err != nil {
		return err
	}
	if _, err := s.f.Seek(n, io.SeekStart); err != nil {
		return err
	}
	s.pos = n
	return nil
}

func (s *fileSink) Finalize() ([]byte, string, error) {
	if err := s.f.Close(); err != nil {
		return nil, "", err
	}
	s.finalized = true
	return nil, s.path, nil
}

func (s *fileSink) Close() error {
	if s.finalized {
		return nil // path was handed off; the consumer (journal/fileecho) owns it
	}
	_ = s.f.Close()
	return os.Remove(s.path)
}
