package binkp

// M_NUL option parsing: the (key, value) dispatch that keeps remoteInfo
// current, binkp version detection, and the binkp/1.1 batch-restart
// eligibility gate derived from it.

import (
	"regexp"
	"strconv"
	"strings"
)

func (s *Session) parseNUL(key, value string) {
	switch strings.ToUpper(key) {
	case "SYS":
		s.remoteInfo.SystemName = value
	case "ZYZ":
		s.remoteInfo.Sysop = value
	case "LOC":
		s.remoteInfo.Location = value
	case "PHN":
		s.remoteInfo.Phone = value
	case "FLG":
		s.remoteInfo.Flags = value
	case "VER":
		s.remoteInfo.Version = value
		s.parseBinkpVersion(value)
		s.internetRex = strings.HasPrefix(value, "Internet Rex")
		if s.config.PeerClosesLast != nil {
			s.peerSameMailer = s.config.PeerClosesLast(value)
		} else {
			s.peerSameMailer = sameMailer(s.config.Version, value)
		}
	case "TIME":
		s.remoteInfo.Time = value
	case "OPT":
		opts := strings.Fields(value)
		s.keepRemoteOptions(opts)
		// FTS-1028: the remote advertising "OPT NR" requests that we send
		// in NR mode. Latch it (it may arrive at any time per §2).
		//
		// binkd's ND/NDA extension is latched the same way. "OPT ND" reads exactly like "OPT NR": it asks
		// US to send in ND mode. "OPT NDA" says the peer supports the
		// ASYMMETRIC form, which is what lets it keep its own receive-side
		// deferral while sending to us in plain mode.
		for _, o := range opts {
			switch {
			case strings.EqualFold(o, "NR"):
				s.peerNR = true
			case strings.EqualFold(o, "ND"):
				s.peerND = true
				// nd-mode-ru.txt §2: "опция ND включает в себя опцию NR" —
				// ND without NR does not exist. binkd behaves the same way on the
				// wire; we latch it here.
				s.peerNR = true
			case strings.EqualFold(o, "NDA"):
				s.peerNDA = true
			}
		}
	}
}

// binkpVersionRE matches a "binkp/X.Y" anywhere in an M_NUL VER value,
// case-insensitively: the last-resort rule in parseBinkpVersion, kept as
// it always was.
var binkpVersionRE = regexp.MustCompile(`(?i)binkp/(\d+)\.(\d+)`)

// binkpVersionToken matches a VER token that IS the protocol version,
// "binkp/X.Y" (anything may follow the minor: "binkp/1.1a"). Matched
// case-sensitively first, then case-insensitively.
var (
	binkpVersionToken     = regexp.MustCompile(`^binkp/(\d+)\.(\d+)`)
	binkpVersionTokenFold = regexp.MustCompile(`(?i)^binkp/(\d+)\.(\d+)`)
)

// parseBinkpVersion extracts the binkp/X.Y protocol version from an
// M_NUL VER value of the form "<mailer-version> binkp/X.Y"
// (binkp11-en.txt §1) and updates remoteMajor / remoteMinor. A value
// with no version leaves them as they are: the constructor default of
// 1.0 (§1 fallback), or what an earlier VER set.
//
// The protocol version is its own token, and a mailer's name may contain
// the word too: WinPoint sends "TCMBinkP/0.71 binkp/1.1", pcbbinkp sends
// "pcbbinkp/1.0 binkp/1.1". So, first that yields a version:
//
//  1. a whitespace-separated token, stripped of surrounding ()[]{},;
//     ("Internet Rex 2.31 Win32 (binkp/1.1)"), that matches "binkp/X.Y"
//     exactly;
//  2. the same, case-insensitively ("BINKP/1.1");
//  3. the first case-insensitive "binkp/X.Y" anywhere -- the rule this
//     used to be, so a VER without a protocol token reads as it always
//     did ("Mailer/9(BinkP/1.1)").
//
// binkd takes the first case-sensitive "binkp/" anywhere,
// which also reads WinPoint as 1.1; reading "TCMBinkP/0.71" as the
// protocol made such a peer binkp/1.0, and an answerer reading it so
// skipped the second batch it was waiting for.
func (s *Session) parseBinkpVersion(value string) {
	tokens := strings.Fields(value)
	for _, re := range []*regexp.Regexp{binkpVersionToken, binkpVersionTokenFold} {
		for _, tok := range tokens {
			m := re.FindStringSubmatch(strings.Trim(tok, "()[]{},;"))
			if m != nil && s.setBinkpVersion(m[1], m[2]) {
				return
			}
		}
	}
	if m := binkpVersionRE.FindStringSubmatch(value); m != nil {
		s.setBinkpVersion(m[1], m[2])
	}
}

// setBinkpVersion stores a parsed binkp version; false (nothing stored) if
// either number does not fit an int.
func (s *Session) setBinkpVersion(majorStr, minorStr string) bool {
	major, err1 := strconv.Atoi(majorStr)
	minor, err2 := strconv.Atoi(minorStr)
	if err1 != nil || err2 != nil {
		return false
	}
	s.remoteMajor = major
	s.remoteMinor = minor
	return true
}

// SupportsBatchRestart reports whether the remote peer advertised
// binkp/1.1 or higher in its M_NUL VER. Peers that omitted the VER
// (or sent a malformed one) are treated as binkp/1.0 per
// binkp11-en.txt §1, and §3 batch restart is only offered "in case
// the other side runs binkp/1.1 or higher". binkd draws the
// line at the same place: anything up to 1.0 is binkp/1.0.
func (s *Session) SupportsBatchRestart() bool {
	return s.remoteMajor*100+s.remoteMinor > 100
}

// EOBReceived reports whether the peer's M_EOB for the current batch has
// arrived. After ReceiveFiles it distinguishes a peer that finished the
// batch (true) from one that vanished mid-batch: a bare EOF breaks the
// receive loop with a NIL error and eobRecv still false). Callers about to run a
// restart batch MUST check it — restarting against a peer that never
// closed the first batch is a wire violation, not a courtesy.
func (s *Session) EOBReceived() bool { return s.eobRecv }

// InboundFileActivity reports whether the peer offered at least one
// M_FILE this session, regardless of how the offer ended (received,
// ack-dropped, declined or abandoned). This is the same fact binkd's
// empty-batch heuristic counts — the offer's command
// frames, not the delivery outcome — so it is the trigger for the
// closing empty batch a binkp/1.1 peer expects after a batch that moved
// files.
func (s *Session) InboundFileActivity() bool { return s.inboundOfferSeen }

// PeerRequestedND reports whether the remote advertised binkd's "OPT ND"
// — a request that WE send in ND mode. Informational (status, logs);
// the engine gates on ndSendActive.
func (s *Session) PeerRequestedND() bool { return s.peerND }

// ndSendActive reports whether this session sends under binkd's ND
// rules: the peer asked for ND, and the peer speaks binkp/1.1 or higher.
//
// The version gate is not decoration. ND is defined only for 1.1+
// (nd-mode-ru.txt §5: "опция ND может предъявляться только при binkp 1.1
// или выше"), and the proof event that releases an ACKed file for
// delivery — the peer's M_EOB in a RESTART batch — cannot occur on a
// peer that has no §3 batch restart. Honouring ND on a 1.0 peer would
// withhold the last file's delivered verdict forever.
func (s *Session) ndSendActive() bool { return s.peerND && s.SupportsBatchRestart() }

// sameMailer reports whether two VER strings name the same product: the
// text before the first '/' ("Mailer/1.2/linux binkp/1.1" → "Mailer").
// A VER that carries no product — empty, or only the "binkp/X.Y"
// protocol token — never matches.
func sameMailer(ours, theirs string) bool {
	product := func(ver string) string {
		name, _, found := strings.Cut(ver, "/")
		if !found || name == "" || strings.EqualFold(name, "binkp") {
			return ""
		}
		return name
	}
	p := product(ours)
	return p != "" && p == product(theirs)
}

// Bounds on the OPT tokens KEPT in remoteInfo.Options. FTS-1026 lets
// M_NUL OPT be repeated without limit, and every token is still read
// for what it switches on (parseNUL latches NR / ND / NDA from the full
// value, the handshake takes a CRAM challenge from it) — but the copy
// kept for display must not grow with what a peer chooses to send. One
// 32 KiB frame holds 16,000 tokens; appended for as long as a peer
// repeated it, the list held about ten bytes for every byte received.
const (
	maxKeptOptions     = 64
	maxKeptOptionBytes = 4 << 10
)

// keepRemoteOptions appends tokens to remoteInfo.Options up to the two
// bounds. Tokens are copied: a kept substring would pin the whole frame
// it was cut from.
func (s *Session) keepRemoteOptions(opts []string) {
	for _, o := range opts {
		if len(s.remoteInfo.Options) >= maxKeptOptions || s.keptOptionBytes+len(o) > maxKeptOptionBytes {
			return
		}
		s.keptOptionBytes += len(o)
		s.remoteInfo.Options = append(s.remoteInfo.Options, strings.Clone(o))
	}
}
