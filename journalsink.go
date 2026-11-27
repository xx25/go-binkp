package binkp

// JournalSink durably stages a fully-received message-toss file (PKT/bundle)
// before its M_GOT is sent, so the bytes survive a crash between the wire ACK
// and message storage. It is consulted for EVERY received file just after the
// body is finalized and just before the ACK; the implementation inspects the
// filename and claims only message-toss files (PKT/bundle), returning ok=false
// for file echoes (which keep their existing in-RAM / persistent hand-off and
// stay out of the journal's scope).
//
// This package deliberately does NOT itself classify PKT/bundle vs file echo — the
// implementation decides.
type JournalSink interface {
	// StageReceived durably writes the just-received file — provided as either
	// in-RAM bytes (data) or an existing on-disk path — into the journal and
	// returns the staged path. It MUST fsync before returning so the bytes are
	// durable before the caller emits M_GOT. ok=false means "not a journaled
	// file": leave the original data/path untouched.
	StageReceived(name string, size, timestamp int64, data []byte, path string) (stagedPath string, ok bool, err error)
}

// stageReceivedFile runs the journal sink (if configured) for a finalized
// inbound file and returns the data/path to carry forward. On a journal claim
// the original persistent hand-off is removed — its bytes now live durably in
// the journal — and the staged path replaces it, so downstream publishing reads
// from the staged copy. A staging error is returned so the caller can ABORT
// before ACKing; the peer then keeps the file for a later session. Shared by
// the receive-only (receive.go) and full-duplex (duplex.go) engines so both
// gain pre-ACK durability from one code path.
func (s *Session) stageReceivedFile(name string, size, timestamp int64, data []byte, path string) ([]byte, string, error) {
	if s.journalSink == nil {
		return data, path, nil
	}
	staged, ok, err := s.journalSink.StageReceived(name, size, timestamp, data, path)
	if err != nil {
		return data, path, err
	}
	if !ok {
		return data, path, nil
	}
	if path != "" && path != staged {
		removeHandoff(path)
	}
	return nil, staged, nil
}
