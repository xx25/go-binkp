package binkp

// binkp handshake, both halves: the server-side Handshake (send-our-info →
// receive-remote-info → validate → M_OK) and the client-side
// HandshakeClient (preamble → read server preamble → M_PWD → await M_OK),
// plus the M_NUL / CRAM-challenge plumbing they share.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// ErrPeerBusy is Handshake's verdict when SessionConfig.AdmitPeer refused
// the authenticated peer: M_BSY was sent, nothing else happened. Not an
// authentication failure — the password verdict stands.
var ErrPeerBusy = errors.New("peer refused busy by the per-link admission")

// ErrWrongSystem is HandshakeClient's result when the answering system
// did not present the address that was called (SessionConfig.
// ExpectAddress): M_ERR was sent and no password response was.
var ErrWrongSystem = errors.New("the answering system is not the one called")

// checkCalledSystem is the originating side's FTS-1026 S4 step: the
// address that was called (SessionConfig.ExpectAddress) must be among
// those the answering system presented. If it is not, the session ends
// with M_ERR — and with that frame alone: Close must not add an M_EOB
// behind a terminal error — and no password response is ever sent.
// Before this the response went to whoever answered, and the identity
// was looked at only after M_PWD and M_OK.
func (s *Session) checkCalledSystem() error {
	want := s.config.ExpectAddress
	if want == "" || presentsAddress(s.remoteInfo.Addresses, want) {
		return nil
	}
	s.sendTerminal(CmdERR("this is not the system we called"))
	// What the peer presented goes into the session record, the queue's
	// last error and the log: a few addresses, each cut short and
	// quoted — it is the peer's text, and one frame holds 32 KiB of it.
	shown := make([]string, 0, 8)
	for _, addr := range s.remoteInfo.Addresses {
		if len(shown) == 8 {
			break
		}
		if len(addr) > 40 {
			addr = addr[:40] + "…"
		}
		shown = append(shown, strconv.Quote(addr))
	}
	more := ""
	if n := len(s.remoteInfo.Addresses) - len(shown); n > 0 {
		more = fmt.Sprintf(" (+%d more)", n)
	}
	presented := strings.Join(shown, " ")
	if presented == "" {
		presented = "no address"
	}
	return fmt.Errorf("%w: called %s, the answering system presented %s%s",
		ErrWrongSystem, want, presented, more)
}

// presentsAddress reports whether want is among addrs. Addresses are
// compared as addresses, not as text: zone, net, node and point as
// numbers (a missing point is 0), and the @domain only when BOTH carry
// one — FTS-1026 lets a peer present 4D or 5D, but two different
// explicit domains are two different systems.
func presentsAddress(addrs []string, want string) bool {
	w, ok := splitAddress(want)
	if !ok {
		return false
	}
	for _, a := range addrs {
		g, ok := splitAddress(a)
		if !ok || g.zone != w.zone || g.net != w.net || g.node != w.node || g.point != w.point {
			continue
		}
		if g.domain == "" || w.domain == "" || strings.EqualFold(g.domain, w.domain) {
			return true
		}
	}
	return false
}

type splitAddr struct {
	zone, net, node, point uint64
	domain                 string
}

// splitAddress parses "zone:net/node[.point][@domain]" by the rules
// the FTN address space has: each number 0..32767, zone and net at
// least 1, and a domain — when there is an "@" at all — that is a
// non-empty run of letters, digits, "_", "~" and "-". Anything else is
// not an address, and what is not an address cannot be the one called.
func splitAddress(addr string) (splitAddr, bool) {
	var a splitAddr
	addr = strings.TrimSpace(addr)
	if at := strings.IndexByte(addr, '@'); at >= 0 {
		a.domain = addr[at+1:]
		addr = addr[:at]
		if a.domain == "" {
			return a, false
		}
		for _, r := range a.domain {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '~', r == '-':
			default:
				return a, false
			}
		}
	}
	zone, rest, ok := strings.Cut(addr, ":")
	if !ok {
		return a, false
	}
	net, rest, ok := strings.Cut(rest, "/")
	if !ok {
		return a, false
	}
	node, point, hasPoint := strings.Cut(rest, ".")
	field := func(s string, min uint64) (uint64, bool) {
		if s == "" {
			return 0, false
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return 0, false
			}
		}
		v, err := strconv.ParseUint(s, 10, 16)
		return v, err == nil && v <= 32767 && v >= min
	}
	if a.zone, ok = field(zone, 1); !ok {
		return a, false
	}
	if a.net, ok = field(net, 1); !ok {
		return a, false
	}
	if a.node, ok = field(node, 0); !ok {
		return a, false
	}
	if hasPoint {
		if a.point, ok = field(point, 0); !ok {
			return a, false
		}
	}
	return a, true
}

// ReleaseAdmission returns the per-link admission lease AdmitPeer handed
// back, exactly once; a no-op for a session that holds none. Whoever
// runs a server-side Handshake with AdmitPeer set must call it when the
// session ends, on every path — a refused handshake, a panic, a
// normal end — or the lease is held forever.
func (s *Session) ReleaseAdmission() {
	s.admitReleaseOnce.Do(func() {
		if s.admitRelease != nil {
			s.admitRelease()
		}
	})
}

// Handshake performs the server-side binkp handshake.
// Returns nil on success (remote authenticated), error on failure.
func (s *Session) Handshake() error {
	err := s.handshakeAnswer()
	s.endHandshake(err)
	return err
}

// endHandshake makes sure a handshake we gave up on ended with a frame.
// The paths that have a specific thing to say (a credential verdict,
// the per-link admission, the wrong system answering) said it already;
// this covers the rest — a timeout, a malformed or missing frame, a
// lookup that failed — which used to end in a bare close. Nothing is
// sent when the peer ended the session itself or the connection is
// gone. The texts are fixed: the error's own text can carry internals.
//
// These are M_BSY, not M_ERR. M_ERR is kept for a verdict about the
// peer — a credential, the wrong system, a frame out of order (FTS-1026
// Table 2 prescribes it there). A timeout or a failure we
// cannot attribute is "try again": a mailer that reads M_ERR as final
// (this one does: a rejected dial fails its queued mail for good) must
// not be told that because one packet was lost. Both sides' deadlines
// fire within a round trip of each other, so the frame does arrive.
func (s *Session) endHandshake(err error) {
	if err == nil || s.terminalSent {
		return
	}
	if isRemoteEnded(err) {
		// The peer's M_ERR / M_BSY ended it; Close must not answer a
		// terminal frame with an M_EOB.
		s.eobSent, s.peerEnded = true, true
		return
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		s.eobSent = true // nobody is there to read an M_EOB either
		return
	}
	var ne net.Error
	switch {
	case errors.Is(err, errResolverFailure):
		// Not the caller's fault and not a policy statement: the
		// non-destructive "try later", its mail stays queued.
		s.sendTerminal(CmdBSY("busy, try later"))
	case errors.Is(err, ErrCRAMMD5Required):
		s.sendTerminal(CmdERR("CRAM-MD5 is required"))
	case isPeerViolation(err):
		// FTS-1026 Table 2: an unexpected known frame is answered M_ERR.
		// This one IS about the peer, and repeating the call will not
		// change it.
		s.sendTerminal(CmdERR("unexpected frame in handshake"))
	case errors.As(err, &ne) && ne.Timeout():
		s.sendTerminal(CmdBSY("handshake timeout"))
	default:
		s.sendTerminal(CmdBSY("handshake failed"))
	}
}

// An M_ADR past either number is LOGGED, never refused or truncated:
// the specification puts no bound on the list, the frame itself is at
// most 32 KiB, and the list is resolved against the configured peers in one
// bulk lookup whatever its length. The largest lists on the network are
// a few dozen AKAs, so a hit here is worth a look — nothing more.
const (
	AddressListTripwire      = 256
	AddressListTripwireBytes = 16 << 10
)

// takeAddresses records the peer's M_ADR, whole and in order.
func (s *Session) takeAddresses(data []byte) {
	addrs := ParseAddresses(data)
	if len(addrs) > AddressListTripwire || len(data) > AddressListTripwireBytes {
		// Counts only: the line must not be the size of the list.
		first := ""
		if len(addrs) > 0 {
			first = addrs[0]
			if len(first) > 64 {
				first = first[:64]
			}
		}
		s.logger.Warn("binkp: unusually long announced address list (accepted)",
			"addresses", len(addrs), "bytes", len(data), "first", first)
	}
	s.remoteInfo.Addresses = addrs
}

// peerViolationError marks a handshake failure the peer caused by
// breaking the protocol's frame order — as opposed to a timeout or a
// fault of ours, which say nothing about the peer.
type peerViolationError struct{ err error }

func (e *peerViolationError) Error() string { return e.err.Error() }
func (e *peerViolationError) Unwrap() error { return e.err }

func peerViolation(format string, a ...any) error {
	return &peerViolationError{fmt.Errorf(format, a...)}
}

func isPeerViolation(err error) bool {
	var v *peerViolationError
	return errors.As(err, &v)
}

func (s *Session) handshakeAnswer() error {
	s.phase = PhaseHandshake
	s.answerer = true
	deadline := time.Now().Add(s.config.HandshakeTimeout)
	_ = s.conn.SetDeadline(deadline)

	// Send our info
	if err := s.sendOurInfo(); err != nil {
		return fmt.Errorf("send info: %w", err)
	}

	// Receive remote info + password
	if err := s.receiveHandshake(); err != nil {
		return fmt.Errorf("receive handshake: %w", err)
	}

	// Validate password
	if err := s.validatePassword(); err != nil {
		// A resolver failure refuses SOFTLY: an internal lookup error
		// is not a peer-visible policy statement — and its text must
		// never reach the wire — so endHandshake answers it M_BSY and
		// the caller's mail stays queued for its normal retry. Every
		// credential verdict keeps its M_ERR with byte-identical text.
		if errors.Is(err, errResolverFailure) {
			return err
		}
		s.sendTerminal(CmdERR(err.Error()))
		return err
	}

	// Per-link admission, after the password verdict and before M_OK
	// (FTS-1026 § 5.1 / § 6.1.1 allow M_BSY at any stage): a
	// multi-transport link may be busy finishing on another transport.
	// The refusal is M_BSY — the non-destructive "try later" the per-IP
	// admission uses too — never M_ERR, which some mailers escalate.
	if s.config.AdmitPeer != nil {
		release, reason, ok := s.config.AdmitPeer(s.remoteInfo.Addresses, s.strongAuth, s.matchedSecret)
		if !ok {
			if reason == "" {
				reason = "busy, try later"
			}
			s.sendTerminal(CmdBSY(reason))
			return ErrPeerBusy
		}
		s.admitRelease = release
	}

	// Send M_OK with the binkd-convention security arg so the caller learns
	// whether we treated the session as password-protected. strongAuth is
	// set by validatePassword iff a non-trivial shared secret matched — the
	// exact "secure" condition (a no-password / "-" / unknown peer is
	// non-secure even when accepted).
	if err := s.writeFrame(CmdOKSecure(s.strongAuth)); err != nil {
		return fmt.Errorf("send M_OK: %w", err)
	}

	s.logger.Info("binkp handshake complete",
		"remote_addrs", s.remoteInfo.Addresses,
		"remote_sys", s.remoteInfo.SystemName,
		"remote_ver", s.remoteInfo.Version,
		"secure", s.strongAuth,
	)

	return nil
}

// HandshakeClient performs the client-side binkp handshake against a server
// that has already accepted our TCP connection. On success the remote has
// authenticated us; ready to call ExchangeFiles. On failure returns the reason.
//
// Order of operations (FTS-1026-conformant, jNode-compatible):
//
//  1. Send our preamble immediately: M_NUL SYS/ZYZ/LOC/VER/TIME via
//     sendClientInfo, then M_ADR if we have addresses.
//  2. Read the server's preamble: NUL frames (including any OPT
//     CRAM-MD5-<challenge>) plus the server's M_ADR via
//     receiveServerHandshake.
//     As soon as the M_ADR is in, checkCalledSystem: if the address
//     we called (ExpectAddress) is not among those presented, M_ERR
//     and out (FTS-1026 S4) — nothing below happens.
//  3. Send M_PWD using the CRAM challenge captured in (2), or
//     plaintext / "-" if no challenge was offered.
//  4. Await M_OK or M_ERR.
//
// Steps (1) and (2) happen in that order on our side, but the
// server's preamble may be in flight in parallel — that's fine; the
// kernel buffers absorb both directions. The previous implementation
// did (2) before (1), which deadlocked against servers (jNode 2.0
// observed) that wait for client data before flushing their preamble:
// both sides waited on each other until their respective handshake
// timeouts. binkd has always sent first; we now match.
func (s *Session) HandshakeClient() error {
	err := s.handshakeCall()
	s.endHandshake(err)
	return err
}

func (s *Session) handshakeCall() error {
	s.phase = PhaseHandshake
	deadline := time.Now().Add(s.config.HandshakeTimeout)
	_ = s.conn.SetDeadline(deadline)

	// (1) Send our preamble first. This unblocks any server that
	// waits for client input before flushing its own preamble.
	if err := s.sendClientInfo(); err != nil {
		return fmt.Errorf("send client info: %w", err)
	}
	if len(s.config.Addresses) > 0 {
		if err := s.writeFrame(CmdADR(s.config.Addresses...)); err != nil {
			return fmt.Errorf("send M_ADR: %w", err)
		}
	}

	// (2) Read the server's preamble. May have arrived before our
	// writes (binkd-style server) or may arrive immediately after
	// (jNode-style server). Either way no deadlock now.
	if err := s.receiveServerHandshake(); err != nil {
		return fmt.Errorf("receive server handshake: %w", err)
	}

	// (3) Downgrade-protection gate. With RequireCRAMMD5 set and a
	// real shared secret configured, the server MUST have offered a
	// CRAM-MD5 challenge or we won't ship the secret in plaintext.
	// Trivial values ("" / "-" / whitespace-only) are nothing to
	// protect — let those through so dialing a no-password peer
	// still works. The trim is isTrivialSecret's.
	if s.config.RequireCRAMMD5 && len(s.cramChallenge) == 0 {
		sp := strings.TrimSpace(s.config.SessionPassword)
		if sp != "" && sp != "-" {
			return ErrCRAMMD5Required
		}
	}

	// (4) Compute and send M_PWD. cramChallenge has been populated
	// inside (2) if the server offered OPT CRAM-MD5-…; otherwise
	// computePasswordResponse falls back to plaintext / "-".
	if err := s.writeFrame(CmdPWD(s.computePasswordResponse())); err != nil {
		return fmt.Errorf("send M_PWD: %w", err)
	}

	return s.awaitHandshakeResult()
}

func (s *Session) receiveServerHandshake() error {
	for i := 0; i < 100; i++ {
		frame, err := s.readWireFrame()
		if err != nil {
			return fmt.Errorf("read frame: %w", err)
		}
		if !frame.Command {
			continue
		}
		switch frame.Type {
		case M_NUL:
			s.processHandshakeNUL(frame.Data)
		case M_ADR:
			s.takeAddresses(frame.Data)
			// FTS-1026 S4, at once: is this the system we called? Before
			// the peek below and long before any password response.
			if err := s.checkCalledSystem(); err != nil {
				return err
			}
			// Some peers emit OPT CRAM-MD5-* AFTER M_ADR rather
			// than before. Drain any immediately-arriving NULs
			// with a short read deadline so we capture the
			// challenge before computing M_PWD.
			if err := s.drainTrailingHandshakeNULs(); err != nil {
				return err
			}
			return nil
		case M_ERR:
			return remoteEnded("remote error: %s", string(frame.Data))
		case M_BSY:
			return remoteEnded("remote busy: %s", string(frame.Data))
		default:
			s.logger.Debug("ignoring frame during handshake", "type", FrameTypeName(frame.Type))
		}
	}
	return fmt.Errorf("no M_ADR received from server")
}

// processHandshakeNUL is the shared M_NUL handler used by both the
// main handshake loop and the post-M_ADR peek. Parses the NUL into
// (key, value), stores standard fields, and captures a CRAM
// challenge if the value is an OPT containing one.
func (s *Session) processHandshakeNUL(data []byte) {
	key, value := ParseNUL(data)
	s.parseNUL(key, value)
	if strings.EqualFold(key, "OPT") {
		if challenge, alg, ok := extractCRAMChallenge(value); ok {
			s.cramChallenge = challenge
			s.cramAlg = alg // selected hash (SHA1 preferred when offered)
		}
	}
}

// Bounds of the post-M_ADR peek: its whole length is the larger of
// postADRPeekRounds quiet intervals and postADRPeekFloor, and it reads
// at most postADRPeekFrames frames. A real answerer that sends its
// challenge late does so in its first frame or two.
const (
	postADRPeekRounds = 8
	postADRPeekFloor  = 2 * time.Second
	postADRPeekFrames = 32
)

// drainTrailingHandshakeNULs absorbs any M_NUL frames the server
// emits after M_ADR, bounded by SessionConfig.PostADRPeek. Real-
// world tolerance for peers (Argus, some FrontDoor descendants)
// that emit OPT CRAM-MD5-* in the post-M_ADR slot. v1 strictness:
//
//   - M_NUL → processHandshakeNUL; continue.
//   - M_ERR / M_BSY → return error (terminal frames must surface
//     immediately; consuming-and-dropping would leave the caller
//     timing out later with the real cause already eaten).
//   - duplicate M_ADR → log warn, continue (we already have
//     addresses from the first one).
//   - any other command frame → return error. There is no unread
//     buffer, so consuming would desync (an M_EOB / M_FILE /
//     M_OK arriving this early is unexpected and the safe
//     response is fail-fast with a useful message). A future v2
//     can add a one-frame pending buffer if a real peer trips
//     this.
//   - read deadline exceeded (i/o timeout) → clean exit; peer is
//     done emitting NULs.
//
// Restores the parent handshake deadline before returning so the
// rest of HandshakeClient (sendClientInfo, M_PWD, awaitHandshake
// Result) reads under the original budget.
func (s *Session) drainTrailingHandshakeNULs() error {
	if s.config.PostADRPeek <= 0 {
		return nil
	}
	parentDeadline := time.Now().Add(s.config.HandshakeTimeout)
	defer s.conn.SetReadDeadline(parentDeadline)

	// The peek is OURS, an extra look for a late challenge — it is not a
	// phase of the protocol, so it has an end of its own. Re-armed per
	// frame with none, an answerer that kept sending M_NUL held this
	// dial, and with it the serial dialer, for as long as it liked.
	peekEnd := time.Now().Add(max(postADRPeekRounds*s.config.PostADRPeek, postADRPeekFloor))
	if peekEnd.After(parentDeadline) {
		peekEnd = parentDeadline
	}
	for frames := 0; ; frames++ {
		now := time.Now()
		if frames >= postADRPeekFrames || !now.Before(peekEnd) {
			return nil
		}
		// The bounds are checked BETWEEN frames only. Clipping this read
		// to peekEnd could cut a frame in half, and a half-read frame
		// loses the framing of everything after it.
		_ = s.conn.SetReadDeadline(now.Add(s.config.PostADRPeek))
		frame, err := s.readWireFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return fmt.Errorf("post-M_ADR peek: %w", err)
		}
		if !frame.Command {
			continue
		}
		switch frame.Type {
		case M_NUL:
			s.processHandshakeNUL(frame.Data)
		case M_ERR:
			return remoteEnded("remote error: %s", string(frame.Data))
		case M_BSY:
			return remoteEnded("remote busy: %s", string(frame.Data))
		case M_ADR:
			s.logger.Warn("duplicate M_ADR after handshake; ignoring",
				"addresses", string(frame.Data))
		default:
			if frame.Type > M_SKIP {
				// Not a frame binkp defines: the spec has unknown frames
				// ignored, so this abort says nothing about the peer.
				return fmt.Errorf("unexpected post-M_ADR frame: %s", FrameTypeName(frame.Type))
			}
			return peerViolation("unexpected post-M_ADR frame: %s", FrameTypeName(frame.Type))
		}
	}
}

func (s *Session) sendClientInfo() error {
	frames := []*Frame{
		CmdNUL("SYS", s.config.SystemName),
		CmdNUL("ZYZ", s.config.Sysop),
		CmdNUL("LOC", s.config.Location),
		CmdNUL("VER", s.config.Version),
		CmdNUL("TIME", time.Now().UTC().Format(time.RFC1123)),
	}
	if opt := s.modeOptions(); opt != "" {
		frames = append(frames, CmdNUL("OPT", opt))
	}
	for _, f := range frames {
		if err := s.writeFrame(f); err != nil {
			return err
		}
	}
	return nil
}

func (s *Session) awaitHandshakeResult() error {
	for i := 0; i < 50; i++ {
		frame, err := s.readWireFrame()
		if err != nil {
			return fmt.Errorf("read M_OK: %w", err)
		}
		if !frame.Command {
			continue
		}
		switch frame.Type {
		case M_OK:
			s.recordRemoteOK(frame.Data)
			secure, known := s.SessionSecure()
			s.logger.Debug("client handshake complete", "secure", secure, "secure_known", known)
			return nil
		case M_ERR:
			return remoteEnded("server rejected: %s", string(frame.Data))
		case M_BSY:
			return remoteEnded("server busy: %s", string(frame.Data))
		case M_NUL:
			// binkp11-en.txt §1: a VER M_NUL may legitimately arrive
			// between our M_PWD and the server's M_OK. Route it
			// through the shared NUL handler so a late VER updates
			// remoteInfo (and, via parseBinkpVersion, batch-restart
			// eligibility) instead of being silently dropped.
			s.processHandshakeNUL(frame.Data)
			continue
		default:
			s.logger.Debug("unexpected frame after PWD", "type", FrameTypeName(frame.Type))
		}
	}
	return fmt.Errorf("no M_OK/M_ERR after sending password")
}

// recordRemoteOK parses the answerer's M_OK argument into the caller-side
// session-security verdict (s.sessionSecure). The binkd convention is a
// literal "secure" or "non-secure" text arg (FRL-1018). We match case-insensitively and check the negative forms first
// ("non-secure"/"insecure" both contain the substring "secure"). An empty
// or unrecognised arg leaves the verdict nil (unknown) so the dialer can
// fall back rather than mislabel a session.
func (s *Session) recordRemoteOK(data []byte) {
	arg := strings.ToLower(strings.TrimSpace(string(data)))
	switch {
	case strings.Contains(arg, "non-secure"), strings.Contains(arg, "insecure"):
		no := false
		s.sessionSecure = &no
	case strings.Contains(arg, "secure"):
		yes := true
		s.sessionSecure = &yes
	}
}

func (s *Session) sendOurInfo() error {
	var frames []*Frame

	// Offer a CRAM-MD5 challenge whenever server-side auth is configured —
	// a static Passwords map OR a lazy ResolvePassword resolver. Both auth
	// sources gate the challenge identically, or a resolver-configured
	// server would silently stop offering CRAM-MD5 (a downgrade to
	// plaintext-only).
	if (len(s.config.Passwords) > 0 || s.config.ResolvePassword != nil) && !s.config.SkipCRAMChallenge {
		challengeHex, err := s.generateCRAMChallenge()
		if err != nil {
			return fmt.Errorf("generate CRAM challenge: %w", err)
		}
		// Offer CRAM-MD5 alone, as binkd, mbcico, Argus, qico, jnode and
		// binkit all do. FTS-1027 allows an lsthf list ("CRAM-SHA1/MD5-"),
		// and we sent one until 2026-09: binkd reads it, but binkit refuses
		// the session ("CRAM-MD5 authentication required"), ginko and golden
		// abort, and jnode and qico silently fall back to a PLAINTEXT M_PWD —
		// which passwordMatches accepts. No surveyed peer answers CRAM-SHA1,
		// so the list bought nothing. validateCRAM still accepts a CRAM-SHA1
		// answer should one arrive.
		frames = append(frames, CmdNUL("OPT", "CRAM-MD5-"+challengeHex))
	}
	if opt := s.modeOptions(); opt != "" {
		frames = append(frames, CmdNUL("OPT", opt))
	}

	frames = append(frames,
		CmdNUL("SYS", s.config.SystemName),
		CmdNUL("ZYZ", s.config.Sysop),
		CmdNUL("LOC", s.config.Location),
		CmdNUL("VER", s.config.Version),
		CmdNUL("TIME", time.Now().UTC().Format(time.RFC1123)),
	)

	for _, f := range frames {
		if err := s.writeFrame(f); err != nil {
			return err
		}
	}

	// Send our addresses
	if len(s.config.Addresses) > 0 {
		if err := s.writeFrame(CmdADR(s.config.Addresses...)); err != nil {
			return err
		}
	}

	return nil
}

func (s *Session) receiveHandshake() error {
	receivedADR := false
	receivedPWD := false

	for i := 0; i < 100; i++ { // safety limit
		frame, err := s.readWireFrame()
		if err != nil {
			return fmt.Errorf("read frame: %w", err)
		}

		if !frame.Command {
			continue // ignore data frames during handshake
		}

		switch frame.Type {
		case M_NUL:
			key, value := ParseNUL(frame.Data)
			s.parseNUL(key, value)

		case M_ADR:
			s.takeAddresses(frame.Data)
			receivedADR = true
			s.logger.Debug("remote addresses", "addrs", s.remoteInfo.Addresses)
			if receivedPWD {
				return nil
			}

		case M_PWD:
			// The FTS-1026 command-argument NUL terminator (e.g. a peer's
			// "TestPw42\x00") is already stripped at the ReadFrame
			// boundary, so frame.Data is canonical here.
			s.remoteInfo.Password = string(frame.Data)
			receivedPWD = true
			// Never log the raw payload: it is the peer's plaintext secret
			// (or CRAM digest). Record only its shape. The full value is
			// available solely via the LogPlaintextAuth-gated mismatch
			// diagnostic.
			s.logger.Debug("received M_PWD",
				"len", len(s.remoteInfo.Password),
				"is_cram", strings.HasPrefix(strings.ToUpper(strings.TrimSpace(s.remoteInfo.Password)), "CRAM-MD5-"))

			// After receiving both ADR and PWD, handshake reception is complete
			if receivedADR {
				return nil
			}

		case M_ERR:
			return remoteEnded("remote error during handshake: %s", string(frame.Data))

		case M_BSY:
			return remoteEnded("remote busy: %s", string(frame.Data))

		case M_EOB:
			// Some implementations send EOB if they have nothing.
			// Accept if we have enough info.
			s.eobRecv = true
			if receivedADR {
				return nil
			}
			return peerViolation("received M_EOB before M_ADR")

		default:
			s.logger.Debug("ignoring frame during handshake", "type", FrameTypeName(frame.Type))
		}
	}

	if !receivedADR {
		return fmt.Errorf("no M_ADR received from remote")
	}
	if !receivedPWD {
		// Some nodes don't send password - treat as empty
		s.remoteInfo.Password = "-"
	}

	return nil
}

// modeOptions builds the transfer-mode token list for our M_NUL "OPT"
// frame — the same list on both the calling and the answering side, since
// neither token's meaning depends on who dialled.
//
//   - "NR"  (FTS-1028) asks the peer to send to us in Non-reliable mode.
//     Opt-in: it costs a round trip per file, so only drop-prone links
//     want it.
//
//   - "NDA" (binkd) says we support ASYMMETRIC ND. It is not a request:
//     it is the token that lets a binkd peer keep ND switched on in ONE
//     direction. Without it, a binkd that has `-nd` configured for us
//     reconciles ND to symmetric, finds we asked for nothing, and clears
//     its own ND flag for the session — so our
//     silence does not merely decline ND, it DISABLES the peer's dupe
//     protection for the mail we send it. Measured on the live rig: with
//     no NDA on our side a binkd configured `-nd` advertised no ND at all.
//
// We deliberately never send "ND" itself, which would ask the peer to
// ND-SEND and oblige our receiver to defer every commit — declined with
// reasons in
func (s *Session) modeOptions() string {
	var tokens []string
	if s.config.OfferNR {
		tokens = append(tokens, "NR")
	}
	if s.config.OfferNDA {
		tokens = append(tokens, "NDA")
	}
	return strings.Join(tokens, " ")
}
