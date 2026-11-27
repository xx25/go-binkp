package binkp

import "fmt"

// SendFiles offers each file to the remote in order: a send-only wrapper
// over ExchangeFiles that the tests drive the client side with. It is a
// test helper only. It throws away what the peer offers back — a real
// caller would lose, for example, the robot reply jNode sends inside the
// request's session — so it is not exported.
//
// Returns the count of files that received M_GOT before any failure.
// Because files are sent strictly in input order, the delivered count
// is also a prefix length: files[0:delivered] were ACKed,
// files[delivered:] were not. On full success delivered == len(files)
// and err is nil. On any failure after at least one ACK, delivered > 0
// AND err is non-nil; the caller should treat files[:delivered] as
// final and only retry the rest.
//
// A file the peer offers back is logged and discarded.
func (s *Session) SendFiles(files []FileToSend) (int, error) {
	received, delivered, skipped, err := s.ExchangeFiles(files)
	if len(received) > 0 {
		s.logger.Warn("SendFiles discarding files offered by peer",
			"count", len(received))
	}
	if len(skipped) > 0 && err == nil {
		// The one-shot path has no queue to defer into: a peer-skipped file
		// simply was not delivered, and the caller must see that.
		err = fmt.Errorf("peer skipped %d of %d files", len(skipped), len(files))
	}
	return delivered, err
}
