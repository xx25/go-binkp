package binkp

// LIVE interop rig against a real binkd. Skipped unless BINKD_INTEROP_ADDR
// names a listening binkd (host:port); BINKD_INTEROP_PWD carries the session
// password that binkd's `node` line declares for us, and BINKD_INTEROP_INBOUND
// (optional) points at binkd's inbound directory so a test can assert what
// actually landed there.
//
// The rig exists because three of the behaviours this package has to get right
// are invisible to a loopback between two sessions of this package: both ends share the same
// completion rule, so a file our sender never terminates still "completes" on
// our own receiver. binkd does NOT share that rule — it completes a file only
// from inside its data-frame handler — and that difference is exactly what the
// probes below pin down.
//
// Bring the peer up with (paths abbreviated):
//
//	binkd -s <cfg>   # address 999:9/1, node 999:9/2 - secret -nd, iport 24554
//
// then:
//
//	BINKD_INTEROP_ADDR=127.0.0.1:24554 BINKD_INTEROP_PWD=secret \
//	BINKD_INTEROP_INBOUND=<inbound> go test -run Binkd -v .

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// binkdRig is the resolved live-peer configuration, or a skip.
type binkdRig struct {
	addr    string
	pwd     string
	inbound string
}

func requireBinkd(t *testing.T) binkdRig {
	t.Helper()
	addr := os.Getenv("BINKD_INTEROP_ADDR")
	if addr == "" {
		t.Skip("BINKD_INTEROP_ADDR unset; live binkd interop rig not running")
	}
	return binkdRig{
		addr:    addr,
		pwd:     os.Getenv("BINKD_INTEROP_PWD"),
		inbound: os.Getenv("BINKD_INTEROP_INBOUND"),
	}
}

// dialBinkd opens one authenticated client session against the live peer,
// presenting the ND-configured AKA (binkd's `node 999:9/2 … -nd`).
func (r binkdRig) dial(t *testing.T) (*Session, func()) {
	t.Helper()
	return r.dialAs(t, "999:9/2@fidonet", nil)
}

// dialAs opens a session under a chosen AKA — 999:9/2 is the peer's
// ND-enabled link, 999:9/3 the plain-mode control — with an optional frame
// observer, which is how a test cuts the connection at a chosen frame.
func (r binkdRig) dialAs(t *testing.T, aka string, obs FrameObserver) (*Session, func()) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", r.addr, 5*time.Second)
	require.NoError(t, err, "dial binkd")
	cfg := DefaultSessionConfig()
	cfg.FrameObserver = obs
	cfg.Addresses = []string{aka}
	cfg.SystemName = "binkp interop rig"
	cfg.Sysop = "Test"
	cfg.Location = "Loopback"
	cfg.Version = "binkptest/1.0 binkp/1.1"
	cfg.SessionPassword = r.pwd
	cfg.HandshakeTimeout = 10 * time.Second
	// Deliberately SHORT: a probe that reproduces a stall must fail fast
	// rather than sit out a production-sized transfer timeout.
	cfg.TransferTimeout = 8 * time.Second
	cfg.PostEOBTimeout = 3 * time.Second
	s := NewSession(conn, cfg)
	require.NoError(t, s.HandshakeClient(), "handshake with binkd")
	return s, func() { _ = s.Close(); _ = conn.Close() }
}

// uniqueName gives each run its own filename so a previous run's file sitting
// in binkd's inbound can't satisfy (or corrupt) this one.
func uniqueName(prefix string) string {
	return fmt.Sprintf("%s%06x.pkt", prefix, time.Now().UnixNano()&0xffffff)
}

// TestBinkdAdvertisesND records what the live peer offers, so the negotiation
// assertions below rest on observed wire facts rather than on the config file.
func TestBinkdAdvertisesND(t *testing.T) {
	rig := requireBinkd(t)
	s, done := rig.dial(t)
	defer done()
	t.Logf("binkd VER=%q OPT=%v", s.RemoteInfo().Version, s.RemoteInfo().Options)
	_, _, _, err := s.ExchangeFiles(nil)
	require.NoError(t, err)
}

// TestBinkdZeroByteFile: a 0-byte file must still complete on binkd. binkd
// detects completion only when a data frame arrives,
// so a sender that emits M_FILE and then nothing leaves the file forever
// incomplete and the session stalls to the transfer timeout.
func TestBinkdZeroByteFile(t *testing.T) {
	rig := requireBinkd(t)
	s, done := rig.dial(t)
	defer done()

	name := uniqueName("z")
	f := FileToSend{Name: name, Data: []byte{}, Mtime: time.Now().Truncate(time.Second)}
	start := time.Now()
	_, delivered, _, err := s.ExchangeFiles([]FileToSend{f})
	t.Logf("zero-byte exchange took %s: delivered=%d err=%v", time.Since(start), delivered, err)
	require.NoError(t, err, "binkd must complete a 0-byte file")
	require.Equal(t, 1, delivered, "binkd must ACK the 0-byte file")
}

// TestBinkdReoffersAcked: the resend-after-a-lost-ACK shape. Session one
// delivers the file; session two offers the SAME file again, as a sender that
// never saw the M_GOT would. binkd still holds it in its inbound, so it answers
// our NR "-1" announce with M_GOT directly and no bytes move. Our
// sender must accept that ACK; discarding it as premature stalls the session
// and re-stalls on every retry.
func TestBinkdReoffersAcked(t *testing.T) {
	rig := requireBinkd(t)

	name := uniqueName("r")
	f := FileToSend{Name: name, Data: []byte("binkp nd interop probe payload"), Mtime: time.Now().Truncate(time.Second)}

	s1, done1 := rig.dial(t)
	_, delivered1, _, err1 := s1.ExchangeFiles([]FileToSend{f})
	done1()
	require.NoError(t, err1)
	require.Equal(t, 1, delivered1, "first send must be ACKed")

	if rig.inbound != "" {
		matches, _ := filepath.Glob(filepath.Join(rig.inbound, "*"))
		t.Logf("binkd inbound after first send: %v", matches)
	}

	s2, done2 := rig.dial(t)
	defer done2()
	start := time.Now()
	_, delivered2, _, err2 := s2.ExchangeFiles([]FileToSend{f})
	t.Logf("re-offer exchange took %s: delivered=%d err=%v", time.Since(start), delivered2, err2)
	require.NoError(t, err2, "re-offering a file binkd already holds must not stall")
	require.Equal(t, 1, delivered2, "binkd's immediate M_GOT must count as delivered")
}

// countInbound reports how many files in binkd's inbound carry name — the
// committed (renamed) copies only. A file binkd is holding under ND is still
// a .tmp with a hashed name and does not match.
func (r binkdRig) countInbound(t *testing.T, name string) int {
	t.Helper()
	if r.inbound == "" {
		t.Skip("BINKD_INTEROP_INBOUND unset; cannot inspect what landed")
	}
	matches, err := filepath.Glob(filepath.Join(r.inbound, name))
	require.NoError(t, err)
	return len(matches)
}

// cutOnGot returns a frame observer that closes conn the instant an M_GOT is
// read — reproducing the exact abort ND exists for: the receiver has the file
// and has acknowledged it, and the sender never learns.
func cutOnGot(conn net.Conn, fired *bool) FrameObserver {
	return func(ev TraceEvent) {
		if *fired || ev.Dir != DirIn || ev.Frame == nil || !ev.Frame.Command || ev.Frame.Type != M_GOT {
			return
		}
		*fired = true
		_ = conn.Close()
	}
}

// TestBinkdNDHoldsUncommittedFileUntilResend is the whole point of the
// change, end to end against a real binkd.
//
// Session 1 dies the moment binkd's M_GOT is read — before our M_EOB can tell
// binkd we got it. Under ND binkd must NOT have committed the file, and our
// side must NOT report it delivered (the withheld verdict), so the row is requeued rather than dropped.
//
// Session 2 re-offers the same file. binkd answers M_GET at offset == size,
// we close it with the terminating empty data frame, and binkd commits it —
// ONCE. No duplicate, no loss, and no file bytes on the wire the second time.
func TestBinkdNDHoldsUncommittedFileUntilResend(t *testing.T) {
	rig := requireBinkd(t)

	name := uniqueName("n")
	f := FileToSend{Name: name, Data: []byte("ND held-file probe: must land exactly once"),
		Mtime: time.Now().Truncate(time.Second)}

	// --- session 1: cut the link on binkd's M_GOT ---
	conn, err := net.DialTimeout("tcp", rig.addr, 5*time.Second)
	require.NoError(t, err)
	var fired bool
	cfg := DefaultSessionConfig()
	cfg.FrameObserver = cutOnGot(conn, &fired)
	cfg.Addresses = []string{"999:9/2@fidonet"}
	cfg.SystemName = "binkp interop rig"
	cfg.Version = "binkptest/1.0 binkp/1.1"
	cfg.SessionPassword = rig.pwd
	cfg.HandshakeTimeout = 10 * time.Second
	cfg.TransferTimeout = 8 * time.Second
	cfg.PostEOBTimeout = 3 * time.Second
	s1 := NewSession(conn, cfg)
	require.NoError(t, s1.HandshakeClient())
	require.True(t, s1.PeerRequestedND(), "binkd must be asking us to ND-send (our OPT NDA kept its ND alive)")

	_, delivered1, _, err1 := s1.ExchangeFiles([]FileToSend{f})
	_ = s1.Close()
	require.True(t, fired, "the probe must actually have cut the session on the M_GOT")
	require.Error(t, err1, "a cut session must not report success")
	require.Equal(t, 0, delivered1,
		"ND: an ACK the peer has not yet committed must NOT count as delivered")
	require.Equal(t, 0, rig.countInbound(t, name),
		"ND: binkd must still be holding the file uncommitted")

	// --- session 2: the resend, which must cost no bytes and dupe nothing ---
	s2, done2 := rig.dial(t)
	defer done2()
	_, delivered2, _, err2 := s2.ExchangeFiles([]FileToSend{f})
	require.NoError(t, err2)
	require.Equal(t, 1, delivered2, "the re-offer must be ACKed")
	require.Equal(t, 1, rig.countInbound(t, name),
		"the file must land in binkd's inbound exactly once")
}

// TestBinkdWithoutNDCommitsImmediately is the control that gives the test
// above its meaning. Dialling the peer's PLAIN link (binkd `node 999:9/3`,
// no -nd) and cutting at the same instant leaves the file already committed
// in binkd's inbound — which is precisely the state that turns our resend
// into the duplicate a peer reported on 2026-09-03.
func TestBinkdWithoutNDCommitsImmediately(t *testing.T) {
	rig := requireBinkd(t)

	name := uniqueName("p")
	f := FileToSend{Name: name, Data: []byte("plain-mode control: committed on receipt"),
		Mtime: time.Now().Truncate(time.Second)}

	conn, err := net.DialTimeout("tcp", rig.addr, 5*time.Second)
	require.NoError(t, err)
	var fired bool
	cfg := DefaultSessionConfig()
	cfg.FrameObserver = cutOnGot(conn, &fired)
	cfg.Addresses = []string{"999:9/3@fidonet"}
	cfg.SystemName = "binkp interop rig"
	cfg.Version = "binkptest/1.0 binkp/1.1"
	cfg.SessionPassword = rig.pwd
	cfg.HandshakeTimeout = 10 * time.Second
	cfg.TransferTimeout = 8 * time.Second
	cfg.PostEOBTimeout = 3 * time.Second
	s := NewSession(conn, cfg)
	require.NoError(t, s.HandshakeClient())
	require.False(t, s.PeerRequestedND(), "the control link must not be in ND mode")

	_, _, _, xerr := s.ExchangeFiles([]FileToSend{f})
	_ = s.Close()
	require.True(t, fired)
	require.Error(t, xerr)
	require.Equal(t, 1, rig.countInbound(t, name),
		"without ND binkd commits on receipt — the state a resend then duplicates")
}

// TestBinkdNDProofLadderMultiFile exercises the ND proof ladder against a real binkd, with more than one file in the batch.
//
// Three files; the link is cut on the SECOND M_GOT. File 1 is proven — binkd
// could only have ACKed file 2 after processing file 2's M_FILE, and
// processing that header is what committed file 1 — so it must be reported
// delivered AND be present in the inbound. File 2 is the outstanding one:
// withheld, and still uncommitted on binkd. File 3 never went.
//
// The resend then carries files 2 and 3, and all three must end up in the
// inbound exactly once each.
func TestBinkdNDProofLadderMultiFile(t *testing.T) {
	rig := requireBinkd(t)

	base := time.Now().Truncate(time.Second)
	files := []FileToSend{
		{Name: uniqueName("m1"), Data: []byte("nd ladder file one"), Mtime: base},
		{Name: uniqueName("m2"), Data: []byte("nd ladder file two"), Mtime: base.Add(time.Second)},
		{Name: uniqueName("m3"), Data: []byte("nd ladder file three"), Mtime: base.Add(2 * time.Second)},
	}

	conn, err := net.DialTimeout("tcp", rig.addr, 5*time.Second)
	require.NoError(t, err)
	var acks int
	cfg := DefaultSessionConfig()
	// Cut on the SECOND M_GOT, so exactly one file is proven and one is not.
	cfg.FrameObserver = func(ev TraceEvent) {
		if ev.Dir != DirIn || ev.Frame == nil || !ev.Frame.Command || ev.Frame.Type != M_GOT {
			return
		}
		acks++
		if acks == 2 {
			_ = conn.Close()
		}
	}
	cfg.Addresses = []string{"999:9/2@fidonet"}
	cfg.SystemName = "binkp interop rig"
	cfg.Version = "binkptest/1.0 binkp/1.1"
	cfg.SessionPassword = rig.pwd
	cfg.HandshakeTimeout = 10 * time.Second
	cfg.TransferTimeout = 8 * time.Second
	cfg.PostEOBTimeout = 3 * time.Second
	s1 := NewSession(conn, cfg)
	require.NoError(t, s1.HandshakeClient())
	require.True(t, s1.PeerRequestedND())

	_, delivered1, _, err1 := s1.ExchangeFiles(files)
	_ = s1.Close()
	require.Error(t, err1)
	require.Equal(t, 1, delivered1,
		"file 1 is proven by binkd's ACK of file 2; file 2 itself is withheld")
	require.Equal(t, 1, rig.countInbound(t, files[0].Name), "file 1 committed")
	require.Equal(t, 0, rig.countInbound(t, files[1].Name), "file 2 still held uncommitted")
	require.Equal(t, 0, rig.countInbound(t, files[2].Name), "file 3 never went")

	// The caller requeues everything past the delivered prefix: files 2 and 3.
	s2, done2 := rig.dial(t)
	defer done2()
	_, delivered2, _, err2 := s2.ExchangeFiles(files[1:])
	require.NoError(t, err2)
	require.Equal(t, 2, delivered2)
	for _, f := range files {
		require.Equal(t, 1, rig.countInbound(t, f.Name),
			"%s must land exactly once across both sessions", f.Name)
	}
}

// TestBinkdRefillDrainsPages: the send list grows inside batch 1
// (SetRefill) and a real binkd takes every page on the one session — under
// ND, where the last ACKed file of a page is uncommitted until the next
// page's first M_FILE and must not be reported final, and in plain mode,
// where it is final at once. What the caller is told is final must already
// be COMMITTED in binkd's inbound at that moment: that is the property a
// page-by-page settlement stands on.
func TestBinkdRefillDrainsPages(t *testing.T) {
	rig := requireBinkd(t)
	for _, tc := range []struct {
		name, aka string
		nd        bool
	}{
		{"nd", "999:9/2@fidonet", true},
		{"plain", "999:9/3@fidonet", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := time.Now().Truncate(time.Second)
			mk := func(prefix string, i int) FileToSend {
				return FileToSend{Name: uniqueName(fmt.Sprintf("%s%d", prefix, i)),
					Data: []byte(fmt.Sprintf("refill %s payload %d", tc.name, i)), Mtime: base.Add(time.Duration(i) * time.Second)}
			}
			all := []FileToSend{mk("p", 0), mk("p", 1), mk("p", 2), mk("p", 3), mk("p", 4)}
			pages := [][]FileToSend{all[2:4], all[4:5]}

			s, done := rig.dialAs(t, tc.aka, nil)
			defer done()
			require.Equal(t, tc.nd, s.PeerRequestedND())

			var finals []int
			s.SetRefill(func(final int, skipped []int) []FileToSend {
				require.Empty(t, skipped)
				finals = append(finals, final)
				if rig.inbound != "" {
					for i := 0; i < final; i++ {
						require.Equal(t, 1, rig.countInbound(t, all[i].Name),
							"%s was reported final but is not committed in binkd's inbound", all[i].Name)
					}
				}
				if n := len(finals); n <= len(pages) {
					return pages[n-1]
				}
				return nil
			})
			_, delivered, skipped, err := s.ExchangeFiles(all[:2])
			require.NoError(t, err)
			require.Empty(t, skipped)
			require.Equal(t, 5, delivered)
			if tc.nd {
				require.Equal(t, []int{1, 3, 4}, finals, "ND: each page's last file is held back one request")
			} else {
				require.Equal(t, []int{2, 4, 5}, finals)
			}
			for _, f := range all {
				require.Equal(t, 1, rig.countInbound(t, f.Name), "%s landed exactly once", f.Name)
			}
		})
	}
}
