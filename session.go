package binkp

// Session is the binkp session struct and its lifecycle: construction,
// the late-bound setters, the central framed-I/O seam (readFrame /
// readWireFrame / writeFrame, where the FrameObserver fires and wire
// bytes are counted), and shutdown (Reject / Close). The protocol logic
// lives in the responsibility-split siblings: handshake.go, auth.go,
// options.go, send.go, receive.go, resume.go, trace.go.

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

// NodeInfo contains information about a remote BinkP node.
type NodeInfo struct {
	SystemName string
	Sysop      string
	Location   string
	Phone      string
	Flags      string
	Version    string
	Time       string
	Addresses  []string
	Options    []string
	Password   string // from M_PWD
}

// ReceivedFile represents a file received during a binkp session. Exactly
// one of Data / Path carries the bytes: Data for an in-RAM receive (resume
// off, or anonymous peer), Path for a persistent receive that was handed off
// by rename without materialising — the caller owns that file and must move
// or remove it.
type ReceivedFile struct {
	Name      string
	Data      []byte
	Path      string
	Size      int64
	Timestamp int64
}

// SessionConfig configures the server side of a binkp session.
type SessionConfig struct {
	// Our identity
	Addresses  []string // our FTN addresses for M_ADR
	SystemName string   // SYS
	Sysop      string   // ZYZ
	Location   string   // LOC
	Version    string   // VER (software version string)

	// Authentication: map of remote address → expected password.
	// Exact 5D keys are checked first, then normalized address keys.
	// Empty map means accept any password. Server-side only.
	Passwords map[string]string

	// SessionPassword is used by HandshakeClient to authenticate to the
	// remote server. Empty string sends "-" (no-password convention).
	// Ignored by the server-side Handshake.
	SessionPassword string

	// Timeouts
	HandshakeTimeout time.Duration
	TransferTimeout  time.Duration // per-file idle timeout

	// PostADRPeek is the maximum time HandshakeClient spends draining
	// trailing M_NULs after the server's M_ADR. Some peers (Argus-
	// lineage, some FrontDoor descendants) emit OPT CRAM-MD5-* after
	// M_ADR rather than before; without this peek the client computes
	// M_PWD with no captured challenge and the auth falls back to
	// plaintext (or `-` for empty passwords), which mismatches.
	//
	// Default 200ms (set by DefaultSessionConfig). 0 disables the
	// peek entirely — preserves historical behaviour for tests that
	// drive the wire by hand. The cost on a well-behaved peer is one
	// short read deadline per dial; negligible against multi-second
	// handshakes.
	PostADRPeek time.Duration

	// PostEOBTimeout bounds the idle wait in ExchangeFiles' post-M_EOB
	// drain — the window during which a binkp/1.1 peer may stream a
	// same-session reply (binkp11-en.txt §3 batch restart). Every
	// command frame received resets it. 0 means default (10s).
	PostEOBTimeout time.Duration

	// MaxBatches caps how many binkp/1.1 §3 batch restarts
	// ExchangeFiles performs before giving up, bounding a peer that
	// generates files without end. 0 means default (4).
	MaxBatches int

	// SkipCRAMChallenge suppresses the server's M_NUL OPT CRAM-MD5-*
	// advertisement so the peer is forced toward sending a plaintext
	// M_PWD. Diagnostic ONLY — never set this for arbitrary inbound
	// peers. Meant to be set per connection, for one peer under
	// diagnosis.
	SkipCRAMChallenge bool

	// RequireCRAMMD5 hardens HandshakeClient against CRAM-MD5
	// downgrade. When set and SessionPassword is a non-trivial secret
	// (anything other than "" / "-"), the client REFUSES to send
	// M_PWD if the server didn't issue an OPT CRAM-MD5-* challenge:
	// the handshake aborts before plaintext touches the wire.
	//
	// Off by default — preserves existing behaviour for peers that
	// genuinely have no shared secret or use the "-" no-password
	// convention. Typically set per link.
	RequireCRAMMD5 bool

	// PartialStore, when non-nil, enables intra-file resume: inbound
	// files are streamed to a persistent partial keyed by
	// (peer, name, size, time), so an aborted transfer resumes from the
	// bytes already held. It is only
	// consulted once a stable peer key has been set via SetPeerKey — a
	// nil store or an unset key falls back to an in-RAM, no-resume
	// receive. Off by default.
	PartialStore PartialStore

	// ReceiveSpoolDir, when non-empty, is a private directory the receive
	// path streams each inbound file into via a disk-backed temp sink when no
	// persistent partial applies — i.e. for ALL peers, anonymous included,
	// regardless of resume. It bounds receive memory so a single large file
	// (e.g. an anonymous direct multi-hundred-MB raw PKT) can never be
	// buffered whole in RAM. Empty ⇒ files are received in RAM (fine when
	// inbound files are known to be small).
	ReceiveSpoolDir string

	// OfferNR advertises FTS-1028 Non-reliable mode (M_NUL "OPT NR") in
	// our handshake preamble — a request that the remote send files to us
	// in NR mode so our receiver can drive intra-file resume from an
	// explicit offset. Independently, when the REMOTE advertises OPT NR we
	// send our files in NR mode (FTS-1028 §2 "MUST send files in NR mode
	// if it supports this"), regardless of this flag. Off by default: NR
	// adds a round-trip per file, so it only pays off on drop-prone links.
	//
	// Timing nuance (an accepted limitation — independent of this
	// flag): a peer's OPT NR is honoured for our NR-send whenever it is observed,
	// EXCEPT one co-buffered with a file's M_GOT — arriving after that ACK but
	// before the next file. That is honoured ONE FILE LATE: the immediately-next
	// file goes out eager (offset 0), the file after it is NR. The full-duplex
	// coordinator commits the next header before it processes the trailing M_NUL.
	// A missed optimisation,
	// not a correctness issue (NR-send is optional; the file transfers either way).
	OfferNR bool

	// OfferNDA advertises binkd's "OPT NDA" (asymmetric ND support) in
	// our handshake preamble. ON by default (DefaultSessionConfig).
	//
	// It asks the peer for nothing. It is what allows a binkd peer with
	// `-nd` configured for our link to keep ND enabled in the one
	// direction it actually protects: the peer holds every file WE send it
	// uncommitted until it knows we received its M_GOT, which closes the
	// resend-after-a-lost-ACK duplicate. Without the token binkd
	// reconciles one-sided ND to OFF and that protection silently
	// disappears.
	OfferNDA bool

	// FrameObserver, when non-nil, is invoked on every complete decoded
	// frame in either direction. Default nil = no tracing. Use
	// NewSlogFrameObserver for a redacted DEBUG-level default. The observer runs synchronously on the session goroutine.
	FrameObserver FrameObserver

	// SessionID is a stable identifier stamped on every TraceEvent and
	// returned by Status, for log correlation. Empty = NewSession
	// auto-generates a short random id.
	SessionID string

	// LogPlaintextAuth is the explicit, off-by-default opt-in for the
	// plaintext auth-failure diagnostic (logAuthMismatch): the only place
	// stored/received secrets and CRAM digests may reach the log. With it
	// false — the default — an auth mismatch is logged with
	// secrets REDACTED, so enabling DEBUG never leaks credentials. Pair it
	// with SkipCRAMChallenge for one peer under diagnosis.
	LogPlaintextAuth bool

	// AcceptFile, when non-nil, is consulted on the receive path BEFORE
	// any M_GOT / M_SKIP is sent for an inbound file, so a receiver can
	// accept / ack-and-drop / decline per file at the wire level. Nil =
	// accept every file. It runs after the SetRefuseFiles name checks, so
	// an explicit refuse-list still wins. The callback is decision-only —
	// the Session keeps owning the receive sink and the resume offset.
	AcceptFile func(FileInfo) AcceptDecision

	// FileResult reports the terminal state of every offer AcceptFile
	// admitted: called exactly once per
	// accepted inbound file, on the session goroutine, at the point
	// this package itself knows the outcome — classic path and duplex
	// engine alike (the duplex engine completes files internally, which
	// is why this cannot live in the caller). Nil = no-op. It
	// pairs with AcceptFile: files the callback skipped/refused (or the
	// refuse-list dropped) never produce a FileResult.
	FileResult func(FileInfo, FileTerminal)

	// FileProgress reports per-direction payload byte deltas as they
	// cross the wire (rx = inbound data written to the receive sink,
	// !rx = outbound file data confirmed written). Feeds the sampled
	// directional throughput monitor. Must be
	// fast and non-blocking. Nil = no-op.
	FileProgress func(rx bool, delta int64)

	// GuardFeed, when non-nil, receives the outstanding
	// NON-RESUMABLE-receive accounting: IncNonResumable fires once when
	// an accepted inbound file's sink resolves NON-persistent (openSink's
	// `persistent=false` — a wall-clock abort would restart that file at
	// offset 0 on the peer's retry, including the PartialStore
	// lock-contention fallback that AcceptFile-time inspection cannot
	// see), and DecNonResumable fires exactly once at that same file's
	// FileResult terminal. Resumable (persistent-partial) receives are
	// never counted. A caller that enforces a wall-clock session limit can
	// use it to spare sessions whose in-flight files could not resume.
	GuardFeed GuardFeed

	// ResolvePassword, when non-nil, is the lazy per-peer server-side
	// password lookup used when no static Passwords map is configured.
	// Given one of the
	// peer's announced addresses it returns the expected session password
	// and whether the peer is configured at all. validatePassword consults
	// it per address (a known peer with an
	// empty/"-" secret authenticates but is not "strong"; an unknown peer
	// is accepted here, for the caller to judge after the handshake).
	// Ignored when Passwords is non-empty.
	ResolvePassword func(peerAddr string) (expected string, known bool)

	// ResolvePasswordErr, when non-nil, is preferred over
	// ResolvePassword: the error-aware lookup. A lookup error refuses
	// the session SOFTLY — no M_ERR, connection closed, the caller's
	// mail stays queued — instead of silently accepting a configured
	// peer as unknown/unauthenticated the way the two-value shape must.
	ResolvePasswordErr func(peerAddr string) (expected string, known bool, err error)

	// ResolvePasswords, when non-nil, is preferred over both: the
	// whole announced list resolved in one call, one answer per
	// address in order, each what ResolvePasswordErr would have said
	// for that address alone. The list is the peer's, so a resolver
	// that costs a query per call is a query count the peer chooses.
	// It is consulted only where ResolvePassword is set too.
	ResolvePasswords func(peerAddrs []string) []PasswordAnswer

	// AdmitPeer, when non-nil, is the per-LINK admission the server-side
	// handshake consults after the password verdict and before M_OK: the
	// peer's announced addresses and whether a non-trivial secret
	// matched. ok=false refuses the session with M_BSY <busyReason> (the
	// non-destructive "try later"; the caller keeps its mail queued) and
	// the handshake returns ErrPeerBusy. ok=true may hand back a release
	// func the session calls exactly once when it ends — e.g. a lease a
	// link reachable over several transports holds while a binkp session
	// is live. nil = admit.
	AdmitPeer func(addrs []string, strongAuth bool, matchedSecret string) (release func(), busyReason string, ok bool)

	// ExpectAddress is the address the caller dialled. When set,
	// HandshakeClient requires the answering system to present it
	// (FTS-1026 S4) before any password response is sent, and ends the
	// session with M_ERR and ErrWrongSystem if it does not. Empty: no
	// check. Caller only.
	ExpectAddress string

	// PeerClosesLast, when non-nil, decides from the answerer's VER
	// whether WE, the caller, hang up first after a clean session
	// instead of giving the peer the usual grace to do it. Return true
	// only for a peer known to wait for the caller — two sides that both
	// wait cost each other the whole grace on every session. nil applies
	// the default: the peer's VER names the same product as our own
	// Version ("Mailer/..." on both sides).
	PeerClosesLast func(peerVersion string) bool

	Logger *slog.Logger
}

// terminalWriteTimeout bounds the LAST frame a session writes — the local-error M_ERR
// M_ERR of a local failure, and Close's parting M_EOB. Both run after the
// coordinator has joined its reader/writer goroutines, so no other
// deadline is left protecting them.
//
// It exists because clearing the deadline there (which is what the local-error M_ERR
// write needed to happen at all) left that write unbounded: against a
// peer whose flow has been blackholed mid-transfer, the kernel keeps
// retransmitting to tcp_retries2 exhaustion — ~925 s on Linux — and the
// session slot stays pinned for ~16 minutes after a 120 s
// TransferTimeout already declared it dead (observed: sessions of
// 985-1000 s against a peer whose payload path was being killed in
// flight).
//
// A terminal control frame is ~200 bytes, so
// 5 s is generous on any live link and short on a dead one.
const terminalWriteTimeout = 5 * time.Second

// rexCloseGrace is how long we wait, answering Internet Rex, for it to hang
// up first once the session has ended cleanly (see Session.Close).
const rexCloseGrace = time.Second

// peerCloseGrace bounds how long we wait, after a clean end, for the peer
// to close first (Close, dpxLingerAfterEmpty). A variable only so this
// package's tests, whose paired sessions both wait, can shorten it.
var peerCloseGrace = 1500 * time.Millisecond

// DefaultSessionConfig returns a config with sensible defaults.
//
// Identity fields (SystemName / Sysop / Location / Version) are
// deliberately left empty / minimal — callers must populate them
// before handshaking. A caller that forgets surfaces as an empty
// M_NUL SYS frame, which is louder than silently advertising a
// product name that is not the caller's.
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{
		Version:          "binkp/1.1",
		HandshakeTimeout: 60 * time.Second,
		TransferTimeout:  120 * time.Second,
		PostADRPeek:      200 * time.Millisecond,
		PostEOBTimeout:   10 * time.Second,
		MaxBatches:       4,
		// binkd's asymmetric-ND token: on by default. It costs 4 bytes of
		// handshake and is what keeps an ND-configured binkd peer's own
		// dupe protection alive for the mail we send it.
		OfferNDA: true,
	}
}

// GuardFeed is the narrow accounting surface a Session reports
// outstanding non-resumable receives to (see SessionConfig.GuardFeed).
// Declared here so the embedder's own accounting type can satisfy it
// implicitly.
type GuardFeed interface {
	IncNonResumable()
	DecNonResumable()
}

// Session represents an inbound binkp session (server side).
type Session struct {
	// maxInboundFiles / inboundOffers: see SetMaxInboundFiles.
	maxInboundFiles int
	inboundOffers   int

	conn       net.Conn
	config     SessionConfig
	remoteInfo NodeInfo
	logger     *slog.Logger

	// admitRelease is the lease SessionConfig.AdmitPeer handed back for
	// this session; ReleaseAdmission calls it once (sync.Once-guarded)
	// when the session ends.
	admitRelease     func()
	admitReleaseOnce sync.Once
	// matchedSecret is the configured secret validatePassword accepted —
	// what AdmitPeer compares against the link's CURRENT record, so a
	// password rotated between the verdict and admission never switches
	// a link on the old credential.
	matchedSecret string

	// guardCounted tracks the inbound files currently counted into
	// config.GuardFeed (key: name|size|timestamp), so the fileResult
	// chokepoint decrements EXACTLY the files guardCountSink
	// incremented — never a declined offer, and never twice (the duplex engine can overlap two receives' lifecycles
	// via the ack-deferred FileResult, so pairing is per file, not a
	// boolean). Guarded by guardMu (teardown/coordinator cross-calls).
	guardMu      sync.Mutex
	guardCounted map[string]struct{}

	eobSent bool

	// terminalSent: our M_ERR or M_BSY has gone out (sendTerminal) — the
	// last frame of this session in our direction. writeFailed: a frame
	// write returned an error, so the stream may end inside a frame and
	// nothing more can be framed onto it.
	terminalSent bool
	writeFailed  bool
	// peerEnded: the PEER's M_ERR / M_BSY ended the session. Nothing of
	// a clean end applies after it either.
	peerEnded bool
	eobRecv   bool

	// answerer is set by Handshake (the server side).
	answerer bool

	// internetRex latches on the peer's VER. Rex 2.31 reads only the
	// pre-FTS-1026 \HH filename escape (peerWireForm), and as a caller it
	// needs the end of session shaped for it (Close). Written and read on
	// the coordinator goroutine only.
	internetRex bool
	// peerCloseWaited: the transfer engine already gave the peer its
	// chance to hang up first (dpxLingerAfterEmpty), so Close need not
	// wait again.
	peerCloseWaited bool
	// peerSameMailer latches on the peer's VER when the peer is one that
	// waits for the caller to hang up (SessionConfig.PeerClosesLast; by
	// default, another instance of our own mailer): two waiting sides
	// must not both wait (closeFirst).
	peerSameMailer bool

	// inboundOfferSeen latches on every M_FILE offer the peer makes this
	// SESSION, whatever terminal the offer reaches — received, ack-dropped,
	// declined or abandoned. It is the fact the peer's empty-batch heuristic
	// observes (binkd counts the M_FILE command frames, not the delivery
	// outcome), so the caller consults it via
	// InboundFileActivity to decide whether a binkp/1.1 peer will restart
	// the batch and is owed the closing empty exchange. Never reset: a
	// session that ever saw an offer keeps the fact.
	inboundOfferSeen bool

	// strongAuth records whether validatePassword matched the peer
	// against a configured NON-TRIVIAL session password in this
	// session. It stays false when no passwords are configured
	// (accept-anything) or only a trivial ("-"/empty) secret matched.
	// StrongAuthenticated exposes it, so a caller can refuse to hand
	// queued mail to a session that wasn't really authenticated.
	strongAuth bool

	// pwValidated records whether a CONFIGURED peer's password was accepted
	// this session — true on a matched secret AND on the empty/"-" "no
	// password configured" branch, false for an unknown/unconfigured peer.
	// Strictly weaker than strongAuth, which the no-password branch never
	// sets. Exposed via PasswordValidated().
	pwValidated bool

	// authKind + authStamped record the TYPED verdict of password
	// validation — the machine-readable
	// sibling of the untyped M_ERR text, stamped at the same points
	// auth.go builds those errors. authKnownPeer mirrors "at least one
	// announced AKA resolved to configured state". authStamped
	// distinguishes "validation ran" from a handshake that died before
	// it (→ AuthProtocolFailure). Exposed via AuthResult(); consumers
	// must never infer outcomes from error strings.
	authKind      AuthKind
	authKnownPeer bool
	authStamped   bool

	// sessionSecure records the answerer's M_OK security verdict as observed
	// by the CALLER (client side): the binkd convention sends "secure" when
	// the session was password-protected and "non-secure" when it was not
	// (FRL-1018; the recommended-only M_OK arg text).
	// nil = the peer sent a bare M_OK with no recognised arg (verdict
	// unknown) — most real mailers always send one. Set by recordRemoteOK in
	// awaitHandshakeResult; exposed via SessionSecure(). The answerer side
	// does not read this (it knows the verdict directly from strongAuth).
	sessionSecure *bool

	cramChallenge []byte

	// cramAlg is the CRAM hash algorithm the CLIENT selected from the
	// server's offered FTS-1027 lsthf list — "SHA1" or "MD5", strongest
	// first that we support (honoring the offerer's most-preferred-first
	// order). Empty until a challenge is captured; computePasswordResponse
	// defaults it to MD5 (the FTS-1027 mandated minimum). The server side
	// reads the algorithm back off the peer's M_PWD token instead.
	cramAlg string

	// remoteMajor / remoteMinor hold the peer's binkp protocol version
	// parsed from its M_NUL VER (binkp/X.Y suffix). They default to
	// 1.0 — an unseen or malformed VER is treated as binkp/1.0 per
	// binkp11-en.txt §1.
	remoteMajor int
	remoteMinor int

	// refuseFiles is the operator's per-link refusal pattern list.
	// Late-bound via SetRefuseFiles between
	// Handshake and ReceiveFiles/ExchangeFiles — it can't live on
	// SessionConfig because the matched Link is only resolved post-
	// handshake. Nil / empty = no patterns, no overhead.
	refuseFiles   []string
	refuseMatcher RefuseMatcher

	// refill, when set, is asked for more files each time the send list
	// runs out in batch 1, before our M_EOB (SetRefill).
	refill RefillFunc

	// refusedPayloadsThisSession tracks file-echo payload names whose
	// paired TIC has already announced them as refusal targets, so the
	// payload-arrives-after-TIC case still drops the body. Lazily
	// allocated by receiveFile when needed.
	refusedPayloadsThisSession map[string]struct{}

	// pending holds at most one frame that a nested receive read ahead but
	// that belongs to an outer consumer loop. reconcileOffset (the inbound
	// intra-file-resume negotiation on the kept ReceiveFiles path) parks a
	// control frame (M_GOT/M_SKIP/M_EOB/M_GET) here when it arrives while
	// reconcileOffset is waiting for the corrected M_FILE resend, so the outer
	// ReceiveFiles loop dispatches it via readFrame instead of swallowing it.
	// (The full-duplex SEND engine does NOT use s.pending — its coordinator
	// routes every frame inline; see duplex.go.)
	pending *Frame

	// peerKey is the resolved, stable peer identity used to key persistent
	// partials for intra-file resume. Empty until SetPeerKey is called
	// (post-handshake, only for peers that resolved to a known link), and
	// while empty receiveFile uses the in-RAM, no-resume path even if a
	// PartialStore is configured.
	peerKey string

	// journalSink, when set (SetJournalSink), durably stages every received
	// message-toss file (PKT/bundle) to disk before its M_GOT is sent, so an
	// already-ACKed file survives a crash before message storage. Unlike the
	// resume PartialStore it covers ALL peers, anonymous included. Both the
	// receive-only (receive.go) and full-duplex (duplex.go) engines consult
	// it just after a body is finalized and just before the ACK.
	journalSink JournalSink

	// peerNR records that the remote advertised FTS-1028 "OPT NR" in its
	// M_NUL stream — a request that we send our files in NR mode. Set by
	// parseNUL; read by the full-duplex engine (dpxProduce, duplex.go) to
	// choose the NR send path (announce offset -1, withhold data until the
	// peer's M_GET).
	peerNR bool

	// armWriteDeadline makes writeFrame give every frame it writes a
	// fresh write deadline. ReceiveFiles sets it: that loop refreshes
	// only the READ deadline, so the handshake's absolute deadline was
	// still the write deadline when an M_GOT went out — and any M_GOT
	// later than HandshakeTimeout after connect failed, losing a file
	// that had arrived whole. (The duplex engine arms its own.)
	armWriteDeadline bool

	// keptOptionBytes is the size of remoteInfo.Options, for its bound
	// (keepRemoteOptions).
	keptOptionBytes int

	// peerND records that the remote advertised binkd's "OPT ND" — a
	// request that we send in ND ("No Dupes") mode, under which the peer
	// holds each file it receives UNCOMMITTED until it knows we got its
	// M_GOT. Set by parseNUL (which also latches peerNR: ND implies NR).
	// Read through ndSendActive, which adds the binkp/1.1 gate.
	//
	peerND bool

	// peerNDA records that the remote advertised "OPT NDA": it supports
	// ASYMMETRIC ND, i.e. the two directions are negotiated
	// independently. Informational here — we never ask the peer to
	// ND-send, so we have no asymmetry of our own to reconcile — but it
	// is the token that makes our own "OPT NDA" meaningful to binkd, and
	// worth surfacing in a session trace.
	peerNDA bool

	// --- Frame observability. Plumbed onto
	// every framed read/write but only materialised when a FrameObserver
	// is configured; the counters/id/phase are otherwise just snapshot
	// state for Status(). ---

	// id is the stable per-session identifier (config.SessionID or an
	// auto-generated short hex), stamped on each TraceEvent.
	id string

	// phase tracks the coarse lifecycle (handshake/xfer/drain) so a trace
	// or Status reads the same state the frame loop is in.
	phase SessionPhase

	// batch is the current binkp batch number (1-based; 0 during the
	// handshake). ExchangeFiles bumps it per §3 restart; Status reports it
	// as the batch count reached.
	batch int

	// bytesIn / bytesOut accumulate FULL WIRE bytes (header + command byte
	// + payload, BEFORE command-NUL normalization) read from / written to
	// the wire this session — counted once per frame at the single I/O seam
	// (readWireFrame / writeFrame).
	bytesIn  int64
	bytesOut int64

	// startedAt anchors the byte-window clock: set at NewSession, the same
	// instant the counters begin. Status derives Duration from it so CPS is
	// computed over EXACTLY the window the bytes were counted in — for both
	// directions (inbound NewSession is pre-handshake; outbound NewSession
	// is post-TCP-connect, inside the transport Dial). Read it via Status.
	startedAt time.Time
}

// readFrame returns a frame previously pushed back by a nested receive,
// or reads the next frame from the wire. Callers set their own read
// deadline before calling; serving a pending frame ignores it (the frame
// is already in hand). Single-slot: recvOffsetRequest only ever pushes
// one frame before returning, so no queue is needed.
func (s *Session) readFrame() (*Frame, error) {
	if s.pending != nil {
		f := s.pending
		s.pending = nil
		// Re-dispatch of a parked frame: trace the queue action but do
		// NOT re-count its bytes (counted at the original wire read). The
		// raw size is not retained across the park, so report the
		// normalized size — informational only, it does not move counters.
		s.trace(DirIn, f, frameWireSize(f), true)
		return f, nil
	}
	return s.readWireFrame()
}

// readWireFrame reads the next frame directly from the connection, the
// single seam where inbound wire bytes are counted and the FrameObserver
// fires for received frames. Callers set their own read deadline first.
// Handshake-phase readers use this (not readFrame) since there is no
// pending pushback during the handshake.
func (s *Session) readWireFrame() (*Frame, error) {
	// ReadFrameWire reports the bytes actually consumed off the wire —
	// header + the on-wire data length BEFORE command-NUL normalization —
	// so a NUL-terminated command frame (Radius/Argus M_PWD "secret\0") is
	// counted at its true length, not the post-trim length frameWireSize
	// would yield. This keeps "wire bytes" honest and cross-end
	// reconciliation exact for real peers.
	f, wire, err := ReadFrameWire(s.conn)
	if err != nil {
		return nil, err
	}
	s.bytesIn += int64(wire)
	s.trace(DirIn, f, wire, false)
	return f, nil
}

// NewSession creates a new server-side binkp session.
func NewSession(conn net.Conn, config SessionConfig) *Session {
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	id := config.SessionID
	if id == "" {
		id = newSessionID()
	}
	return &Session{
		conn:        conn,
		config:      config,
		logger:      logger,
		remoteMajor: 1,
		id:          id,
		startedAt:   time.Now(),
	}
}

// RemoteInfo returns collected info about the remote node.
func (s *Session) RemoteInfo() NodeInfo {
	return s.remoteInfo
}

// SetRefuseFiles installs the operator's per-link inbound-file
// refusal patterns. The Session takes ownership of the slice (no
// copy). Safe to call between Handshake() and ReceiveFiles() /
// ExchangeFiles(); not safe to call concurrently with frame I/O.
// Empty / nil disables refusal entirely.
//
// The pattern language is the caller's: m.Match decides. A non-empty
// pattern list with no Match is a programming error and panics — a
// refusal list that silently matches nothing is the worse failure.
func (s *Session) SetRefuseFiles(patterns []string, m RefuseMatcher) {
	if len(patterns) > 0 && m.Match == nil {
		panic("binkp: SetRefuseFiles: patterns without a RefuseMatcher.Match")
	}
	s.refuseFiles = patterns
	s.refuseMatcher = m
}

// RefillFunc supplies the next page of a send list that is longer than
// the caller wants to stage at once. The engine calls it on its
// coordinator goroutine every time the list so far has been processed
// to its end in batch 1, BEFORE it sends our M_EOB.
//
// final is how many leading entries of the cumulative send list have a
// FINAL verdict: each is delivered, except the indices in skipped (the
// peer's M_SKIP). It is the whole list, or the whole list less its last
// entry when that file is ACKed by an ND peer but not yet proven
// committed there — our next M_FILE or M_EOB is what commits it, so the
// caller must not book it yet. skipped is cumulative and the callee's to
// keep.
//
// The returned files are appended to the send list (indices continue);
// an empty return ends the refills and the engine sends M_EOB. The call
// blocks the session's frame handling, so it must be bounded: it runs on
// the peer's timeout budget.
type RefillFunc func(final int, skipped []int) []FileToSend

// SetRefill installs fn for the next ExchangeFiles. Like SetRefuseFiles
// it is late-bound between Handshake and the exchange; nil disables it.
func (s *Session) SetRefill(fn RefillFunc) { s.refill = fn }

// RefuseMatcher is the caller-supplied knowledge behind SetRefuseFiles.
// The session itself knows neither a pattern syntax nor the TIC format.
type RefuseMatcher struct {
	// Match reports the first pattern that name matches. Required
	// whenever a pattern list is installed.
	Match func(patterns []string, name string) (pattern string, ok bool)
	// TICPayloadNames returns the payload filenames a received file-echo
	// control file (".tic") announces — every name the payload may
	// arrive under — or nil when it does not parse. It is handed the
	// TIC as a STREAM (a received file of any size named *.tic) and must
	// not load it whole. Optional: nil disables paired refusal, where a
	// refused payload's TIC is dropped with it.
	TICPayloadNames func(tic io.Reader) []string
}

// SetMaxInboundFiles bounds how many files the peer may offer in this
// session (every M_FILE counts, however it is answered; the corrected
// M_FILE that answers our M_GET does not). Past it the session ends
// with M_BSY: what was acknowledged is delivered, the rest stays with
// the sender for its next call. Zero or less = no bound. Same call
// timing as SetRefuseFiles. A declined file costs a header and a
// received one an inode, so an unbounded count is a peer's to spend.
func (s *Session) SetMaxInboundFiles(n int) { s.maxInboundFiles = n }

// ErrTooManyFiles ends a session whose peer offered more files than
// SetMaxInboundFiles allows.
var ErrTooManyFiles = errors.New("too many files offered in one session")

// countInboundOffer counts one offered file against the bound.
func (s *Session) countInboundOffer() error {
	s.inboundOffers++
	if s.maxInboundFiles > 0 && s.inboundOffers > s.maxInboundFiles {
		return fmt.Errorf("%w (limit %d)", ErrTooManyFiles, s.maxInboundFiles)
	}
	return nil
}

// SetPeerKey installs the resolved, stable peer identity used to key
// persistent partials for intra-file resume (a matched link ID / canonical
// 5D address — never a raw socket IP). The caller sets it post-handshake,
// only for peers that resolved to a known link; anonymous/unresolved peers
// must leave it unset so they get no persistent resume. Same call-timing
// rules as SetRefuseFiles: between Handshake() and ReceiveFiles() /
// ExchangeFiles(), not concurrent with frame I/O. No effect unless a
// PartialStore is also configured.
func (s *Session) SetPeerKey(peer string) {
	s.peerKey = peer
}

// SetPartialStore late-binds the resume partial store onto an already-
// constructed session, for a caller that only knows the peer — and so
// whether to resume — after the handshake. Symmetric with SetRefuseFiles / SetPeerKey
// and subject to the same call-timing rules. Pair it with SetPeerKey;
// neither alone enables resume.
func (s *Session) SetPartialStore(store PartialStore) {
	s.config.PartialStore = store
}

// SetReceiveSpoolDir late-binds the disk-backed receive-sink directory onto an
// already-built session (same late-binding pattern as SetJournalSink). Set for
// EVERY peer so receive memory is bounded regardless of whether the peer
// resolved to a link. Empty ⇒ the in-RAM fallback.
func (s *Session) SetReceiveSpoolDir(dir string) {
	s.config.ReceiveSpoolDir = dir
}

// SetJournalSink late-binds the durable receive journal onto an already-
// constructed session. Set it post-handshake for EVERY peer (anonymous
// included) — the journal's purpose is crash-durability of ACKed mail, not
// resume, so it is not gated on a resolved peer key. Same call-timing rules as
// SetPeerKey / SetPartialStore: between handshake and ReceiveFiles() /
// ExchangeFiles(), not concurrent with frame I/O. A nil sink disables
// journaling (the pre-journal behaviour).
func (s *Session) SetJournalSink(sink JournalSink) {
	s.journalSink = sink
}

// SetAcceptFile late-binds the pre-ACK inbound-file decision callback onto
// an already-constructed session (for a caller whose decision is only
// known after the handshake). Same call-timing rules as SetRefuseFiles /
// SetPartialStore: between Handshake() and ReceiveFiles() / ExchangeFiles(),
// not concurrent with frame I/O. Nil restores accept-everything.
func (s *Session) SetAcceptFile(fn func(FileInfo) AcceptDecision) {
	s.config.AcceptFile = fn
}

// SetFileResult late-binds the per-accepted-offer completion hook —
// the pairing half of SetAcceptFile, same
// call-timing rules. Nil restores no-op.
func (s *Session) SetFileResult(fn func(FileInfo, FileTerminal)) {
	s.config.FileResult = fn
}

// SetFileProgress late-binds the per-direction payload byte-delta hook,
// same call-timing rules as SetAcceptFile. Nil restores no-op.
func (s *Session) SetFileProgress(fn func(rx bool, delta int64)) {
	s.config.FileProgress = fn
}

// RemoteAddr returns the TCP address of the remote end.
func (s *Session) RemoteAddr() string {
	return s.conn.RemoteAddr().String()
}

func (s *Session) effectivePostEOBTimeout() time.Duration {
	if s.config.PostEOBTimeout > 0 {
		return s.config.PostEOBTimeout
	}
	return 10 * time.Second
}

func (s *Session) effectiveMaxBatches() int {
	if s.config.MaxBatches > 0 {
		return s.config.MaxBatches
	}
	return 4
}

// Reject sends an M_ERR frame carrying reason and closes the connection
// (AbortWithFrame: half-close and a bounded drain first, so the frame
// is not lost to a reset). Use to terminate a session due to local policy
// (strict-peer rejection, ambiguous link resolution, banned peer)
// rather than a routine no-files completion — the remote can then
// log a precise reason instead of seeing what looks like a polite
// "nothing to send" close.
//
// Reject suppresses the EOB that the deferred Close would otherwise
// send, since M_ERR is the terminal frame in this direction. The
// caller's deferred Close is harmless after Reject — its own
// conn.Close call returns an already-closed error which we ignore.
func (s *Session) Reject(reason string) error {
	if s.conn == nil {
		return nil
	}
	return s.AbortWithFrame(M_ERR, reason)
}

// terminalDrain bounds how long Close keeps reading after our M_ERR or
// M_BSY and the half-close that follows it. Closing a socket that still
// has unread input resets the connection, and a reset can discard the
// terminal frame before the peer has read it — the peer then logs a
// dropped connection instead of the reason. A peer that hangs up on the
// frame ends the drain at once; one that keeps streaming costs this much.
const terminalDrain = 2 * time.Second

// maxTerminalText bounds the argument of our M_ERR / M_BSY.
const maxTerminalText = 200

// sendTerminal writes the session's last frame in our direction — M_ERR
// or M_BSY — bounded by terminalWriteTimeout, and latches it: nothing
// is written after it (Close adds no M_EOB behind it), and a second
// call is a no-op. It writes nothing onto a stream a failed write may
// have left mid-frame.
func (s *Session) sendTerminal(frame *Frame) {
	if s.conn == nil || s.terminalSent {
		return
	}
	s.terminalSent = true
	s.eobSent = true // block any subsequent sendEOB
	if s.writeFailed {
		return
	}
	if len(frame.Data) > maxTerminalText {
		// The text is often an error string, and some carry the peer's
		// own words. A frame too large to send would be no frame at all.
		frame.Data = frame.Data[:maxTerminalText]
	}
	s.armWriteDeadline = false
	_ = s.conn.SetWriteDeadline(time.Now().Add(terminalWriteTimeout))
	if err := s.writeFrame(frame); err != nil {
		s.logger.Debug("terminal frame write failed",
			"type", FrameTypeName(frame.Type), "error", err)
	}
}

// AbortWithFrame ends the session the one way binkp allows a side to
// give up: a single M_ERR (fatal) or M_BSY (try later) carrying text,
// then a half-close, a bounded drain and the close (FTS-1026: both may
// be sent at any stage). Every local give-up goes through here or
// through sendTerminal + the caller's Close; a bare close, which the
// peer cannot tell from a network fault, is not one of the options.
// typ other than M_BSY is sent as M_ERR.
//
// Call it between phases only — after a handshake, before or after a
// transfer call — never while ExchangeFiles or ReceiveFiles is running:
// those own the wire and end a failed transfer with their own M_ERR.
func (s *Session) AbortWithFrame(typ uint8, text string) error {
	if s.conn == nil {
		return nil
	}
	if typ == M_BSY {
		s.sendTerminal(CmdBSY(text))
	} else {
		s.sendTerminal(CmdERR(text))
	}
	return s.Close()
}

// Close performs graceful session shutdown.
func (s *Session) Close() error {
	if s.conn == nil {
		return nil
	}

	// Send EOB if we haven't. Bounded: Close is also reached on paths that
	// never ran exchangeDuplex's teardown (a handshake failure, Reject's
	// caller), where the deadline in effect may be cleared or belong to a
	// finished phase. A WRITE-only deadline leaves the graceful-drain read
	// deadline set below untouched.
	_ = s.conn.SetWriteDeadline(time.Now().Add(terminalWriteTimeout))
	if !s.eobSent {
		_ = s.sendEOB()
	}

	// Graceful TCP shutdown: half-close our write side, then drain the
	// peer's remaining bytes before the hard Close. The CloseWrite
	// capability is taken via an INTERFACE, not the concrete *net.TCPConn:
	// a caller may wrap the connection (a wall-clock guard, say) and
	// forward CloseWrite to the underlying TCP socket. Asserting the
	// concrete type would silently skip the graceful shutdown for every
	// wrapped connection. On a force-aborted
	// conn the drain returns immediately (the wrapper's latch), which is
	// correct — an aborted session need not drain.
	//
	// Internet Rex 2.31 calling us logs "? BinkP error: remote dropped
	// connection." for a session that ended cleanly unless IT hangs up
	// first, measured in the test zone: it reads once more after its last
	// M_EOB (our FIN won that race in 3 sessions of 4), and after sending
	// any file that is not a packet it waits for a THIRD, empty batch
	// before it hangs up at all. So: one more M_EOB, then let Rex close
	// (~3 ms later, 0 errors in 12 sessions). Every other caller keeps the
	// immediate close — binkd does the same, and nothing else needs this.
	ended := s.terminalSent || s.peerEnded || s.writeFailed
	if s.answerer && s.internetRex && s.eobSent && s.eobRecv && !ended {
		_ = s.writeFrame(CmdEOB())
		_ = s.conn.SetReadDeadline(time.Now().Add(rexCloseGrace))
		buf := make([]byte, 1024)
		for {
			if _, err := s.conn.Read(buf); err != nil {
				break
			}
		}
	}
	// After a clean end (both M_EOBs) every peer gets the same courtesy,
	// bounded: let it hang up first, then send our FIN. Taurus 5.101, as
	// answerer, logged "Aborting due to carrier loss" for a complete
	// two-batch session our FIN reached 0.1 ms after its last M_EOB. A
	// peer that closes at once costs nothing; one that waits for us costs
	// peerCloseGrace. (After the Rex drain above this returns at once.)
	if s.eobSent && s.eobRecv && !ended && !s.peerCloseWaited && !s.closeFirst() {
		_ = s.conn.SetReadDeadline(time.Now().Add(peerCloseGrace))
		buf := make([]byte, 1024)
		for {
			if _, err := s.conn.Read(buf); err != nil {
				break
			}
		}
	}
	if cw, ok := s.conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		drain := 500 * time.Millisecond
		if s.terminalSent {
			drain = terminalDrain
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(drain))
		buf := make([]byte, 1024)
		for {
			if _, err := s.conn.Read(buf); err != nil {
				break
			}
		}
	}

	return s.conn.Close()
}

// closeFirst reports whether we hang up at once after a clean end instead
// of waiting for the peer to. Only a caller talking to another instance
// of the same mailer does: that answerer waits for us, and two waiting
// sides would each cost the other the whole grace on every session.
func (s *Session) closeFirst() bool { return !s.answerer && s.peerSameMailer }

// --- Internal methods ---

func (s *Session) writeFrame(frame *Frame) error {
	frame = s.peerWireForm(frame)
	// SummarizeFrame, not frame.String(): the latter renders an M_NUL's raw
	// value (leaking an outbound OPT CRAM-MD5-<challenge>) and is the
	// legacy TX debug line. The redacted summary keeps secrets out of the
	// default DEBUG stream even with no FrameObserver configured.
	s.logger.Debug("sending frame", "type", SummarizeFrame(frame))
	if s.armWriteDeadline && s.config.TransferTimeout > 0 {
		_ = s.conn.SetWriteDeadline(time.Now().Add(s.config.TransferTimeout))
	}
	cw := countingConnWriter{w: s.conn}
	if err := WriteFrame(&cw, frame); err != nil {
		// Only a frame that got PART of the way out poisons the stream;
		// one that never started (a deadline already past, a frame too
		// large to send) leaves it able to carry our terminal frame.
		if cw.n > 0 {
			s.writeFailed = true
		}
		return err
	}
	// Counted/traced only after a fully-written frame, so bytesOut is
	// exactly the bytes that made it onto the wire. Our writer never
	// NUL-terminates command frames, so frameWireSize is the true size.
	wire := frameWireSize(frame)
	s.bytesOut += int64(wire)
	s.trace(DirOut, frame, wire, false)
	return nil
}

// countingConnWriter counts the bytes a frame write put on the wire, so
// a failed write can be told apart from one that never began.
type countingConnWriter struct {
	w io.Writer
	n int
}

func (c *countingConnWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += n
	return n, err
}

// normalizeAddressExact normalizes an FTN address while preserving @domain.
func normalizeAddressExact(addr string) string {
	addr = strings.TrimSpace(addr)
	addr = strings.ToLower(addr)
	if idx := strings.Index(addr, "@"); idx != -1 {
		local := strings.TrimSuffix(addr[:idx], ".0")
		return local + addr[idx:]
	}
	return strings.TrimSuffix(addr, ".0")
}

// normalizeAddress normalizes an FTN address for comparison.
// Removes @domain, .0 point suffix, converts to lowercase.
func normalizeAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	addr = strings.ToLower(addr)
	if idx := strings.Index(addr, "@"); idx != -1 {
		addr = addr[:idx]
	}
	addr = strings.TrimSuffix(addr, ".0")
	return addr
}
