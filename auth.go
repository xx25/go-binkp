package binkp

// Authentication for binkp sessions: password validation (server side),
// CRAM-MD5 challenge/response, and the redacted auth-failure diagnostic.

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// errResolverFailure marks a session whose per-peer secret lookup
// itself failed (store error via ResolvePasswordErr). Handshake
// refuses SOFTLY on it — no M_ERR goes on the wire (an internal
// failure is not a peer-visible policy statement), the connection
// closes, and the caller's mail stays queued for its normal retry.
var errResolverFailure = errors.New("session password lookup failed")

// ErrCRAMMD5Required is returned by HandshakeClient when
// SessionConfig.RequireCRAMMD5 is set, a non-trivial
// SessionPassword is configured, and the server's preamble did
// NOT include an OPT CRAM-MD5-* challenge. Operator-config /
// security-policy failure; a caller should treat it as a
// permanent error (no retry storm on a downgrading peer).
var ErrCRAMMD5Required = errors.New("peer did not offer CRAM-MD5 and RequireCRAMMD5 is set — refusing to send plaintext M_PWD")

// cramHash maps an FTS-1027 CRAM algorithm name (case-insensitive) to its
// HMAC hash constructor. MD5 is the spec's mandated minimum (§1.3); SHA1 is
// the stronger optional algorithm. The returned canonical name is the
// uppercase token used on the wire ("CRAM-<ALG>-<hex>").
func cramHash(alg string) (newHash func() hash.Hash, canonical string, ok bool) {
	switch strings.ToUpper(alg) {
	case "MD5":
		return md5.New, "MD5", true
	case "SHA1":
		return sha1.New, "SHA1", true
	}
	return nil, "", false
}

// cramComputeDigest builds the "CRAM-<ALG>-<hex>" M_PWD response for a secret,
// challenge, and algorithm. The caller guarantees alg is one cramHash knows.
func cramComputeDigest(alg, secret string, challenge []byte) string {
	newHash, canonical, _ := cramHash(alg)
	mac := hmac.New(newHash, []byte(secret))
	mac.Write(challenge)
	return "CRAM-" + canonical + "-" + hex.EncodeToString(mac.Sum(nil))
}

func (s *Session) computePasswordResponse() string {
	if len(s.cramChallenge) == 0 {
		if s.config.SessionPassword == "" {
			return "-"
		}
		return s.config.SessionPassword
	}
	alg := s.cramAlg
	if _, _, ok := cramHash(alg); !ok {
		alg = "MD5" // safety net: FTS-1027 mandated minimum
	}
	// A caller with NO password answers a challenge with the digest of the
	// no-password word "-", never of the empty string: that is what binkd
	// sends on the wire and what MBSE and
	// FTNd VERIFY for a caller they hold no password for — the digest of
	// "" got "Bad password" from both. binkd and this node's own answerer
	// take either from a password-less peer.
	secret := s.config.SessionPassword
	if secret == "" {
		secret = "-"
	}
	return cramComputeDigest(alg, secret, s.cramChallenge)
}

// extractCRAMChallenge pulls the raw challenge bytes AND the algorithm we will
// answer with out of an M_NUL OPT value. FTS-1027 §1.3/§1.6 defines the wire
// form as "CRAM-<lsthf>-<challenge>", where <lsthf> is a slash-delimited list
// of hash algorithms most-preferred-first (e.g. "SHA1/MD5") and <challenge> is
// hex. The common binkd/jNode form is the degenerate single-algorithm
// "CRAM-MD5-<challenge>".
//
// The list <-> challenge boundary is the LAST '-' in the token: the challenge
// is hex (no '-') and algorithm names never contain '-', so splitting on the
// final '-' is unambiguous. We select the FIRST algorithm in the offered list
// that we support, honoring the offerer's most-preferred-first order (FTS-1027
// §1.6) — SHA1 ahead of MD5 when both are offered first, MD5 alone for a
// bare binkd offer. A list with no algorithm we support yields no challenge,
// so we never claim one we cannot answer (and never silently downgrade to
// plaintext when a usable algorithm WAS offered).
func extractCRAMChallenge(optValue string) (challenge []byte, alg string, ok bool) {
	for _, token := range strings.Fields(optValue) {
		if !strings.HasPrefix(strings.ToUpper(token), "CRAM-") {
			continue
		}
		rest := token[len("CRAM-"):]
		dash := strings.LastIndex(rest, "-")
		if dash < 0 {
			continue // no challenge segment
		}
		algList, challengeHex := rest[:dash], rest[dash+1:]
		selected, found := selectCRAMAlg(algList)
		if !found {
			continue // no algorithm we support → don't claim this challenge
		}
		if raw, err := hex.DecodeString(challengeHex); err == nil {
			return raw, selected, true
		}
	}
	return nil, "", false
}

// selectCRAMAlg returns the first algorithm in an FTS-1027 slash-delimited
// list (most-preferred-first) that we support, as the canonical uppercase
// name. "SHA1/MD5" → "SHA1"; "MD5/SHA1" → "MD5" (honor the offerer's order);
// "MD5" → "MD5"; an all-unknown list → ok false.
func selectCRAMAlg(algList string) (alg string, ok bool) {
	for _, a := range strings.Split(algList, "/") {
		if _, canonical, supported := cramHash(a); supported {
			return canonical, true
		}
	}
	return "", false
}

// StrongAuthenticated reports whether this session validated the peer
// against a configured non-trivial session password. False when no
// passwords were configured (accept-anything) or only a trivial
// ("-"/empty) secret matched. Callers handing the peer privileged
// treatment — e.g. handing it queued mail — MUST gate on this rather
// than on stored config, since a successful handshake alone is not
// proof of identity when no real secret was checked.
func (s *Session) StrongAuthenticated() bool { return s.strongAuth }

// PasswordValidated reports whether a CONFIGURED peer's password was
// accepted this session — true on a matched secret AND on the empty/"-"
// "no password configured" branch, false for an unknown peer or when no
// auth was configured at all. It is strictly weaker than
// StrongAuthenticated (which the no-password branch never sets).
func (s *Session) PasswordValidated() bool { return s.pwValidated }

// stampAuth records the typed validation verdict (once — the first
// stamp wins, matching the first-error-wins shape of validatePassword).
func (s *Session) stampAuth(kind AuthKind, knownPeer bool) {
	if s.authStamped {
		return
	}
	s.authKind, s.authKnownPeer, s.authStamped = kind, knownPeer, true
}

// AuthResult returns the typed outcome of this session's password
// validation. When the handshake died before
// validation ran, the kind is AuthProtocolFailure. Advertised carries
// whatever addresses the peer had announced by then (possibly none).
// It never contains secrets; consumers must never fall back to parsing
// error strings.
func (s *Session) AuthResult() AuthResult {
	kind, known := s.authKind, s.authKnownPeer
	if !s.authStamped {
		kind, known = AuthProtocolFailure, false
	}
	return AuthResult{
		Kind:       kind,
		Advertised: append([]string(nil), s.remoteInfo.Addresses...),
		KnownPeer:  known,
	}
}

// SessionSecure reports the binkp session-security verdict the ANSWERER
// declared in its M_OK argument, as seen by the CALLER (client side). The
// answerer sends "secure" when the session was password-protected and
// "non-secure" when it was not (binkd convention, FRL-1018). known is
// false when the peer sent a bare M_OK with no recognised arg, in which
// case secure is meaningless — the caller falls back to whether it
// presented a non-trivial secret. Always (false, false) on the answerer
// side, which never reads its own M_OK.
func (s *Session) SessionSecure() (secure, known bool) {
	if s.sessionSecure == nil {
		return false, false
	}
	return *s.sessionSecure, true
}

// acceptSecret records the two-verdict outcome for an accepted
// expected secret: pwValidated always; strongAuth ONLY when the secret
// is non-trivial under the canonical trim rule (so the empty/"-" "no
// password expected" convention, or a whitespace-only stored secret,
// authenticates but never counts as strong). One helper for every
// acceptance arm — static-map and resolver — so the verdict semantics
// cannot drift between the two ladders; they are the binkp mirror of
// the EMSI transports' shared ValidateInboundAuth.
func (s *Session) acceptSecret(expected string) {
	s.pwValidated = true
	s.matchedSecret = expected
	s.strongAuth = !isTrivialSecret(expected)
	if s.strongAuth {
		s.stampAuth(AuthStrong, true)
	} else {
		s.stampAuth(AuthConfiguredOpen, true)
	}
}

// akaSecret pairs one announced peer address with the secret configured
// for it, for the FTS-1026 §6.1 cross-AKA consistency check.
type akaSecret struct {
	addr     string
	expected string
}

// inconsistentAKASecrets implements the FTS-1026 §6.1 rule (Table 2 R2):
// when the peer's presented AKAs resolve to CONFIGURED secrets that
// differ, the session must be refused with M_ERR rather than
// authenticated against whichever AKA happens to match first — otherwise
// a peer knowing only the weakest AKA's secret could authenticate a
// session that also claims the stronger AKAs. All trivial forms
// (empty/"-"/whitespace — the "no password expected" convention) count
// as the same "no password" value; comparison is otherwise exact, since
// binkp session passwords are case- and byte-sensitive. The legitimate
// multi-AKA case — several addresses of ONE link sharing one secret —
// never trips this.
func inconsistentAKASecrets(found []akaSecret) bool {
	if len(found) < 2 {
		return false
	}
	canon := func(secret string) string {
		if isTrivialSecret(secret) {
			return ""
		}
		return secret
	}
	first := canon(found[0].expected)
	for _, f := range found[1:] {
		if canon(f.expected) != first {
			return true
		}
	}
	return false
}

// errInconsistentPasswords builds the refusal error; its text goes on
// the wire verbatim as the M_ERR argument (handshake.go), matching the
// spec's "Report inconsistent password settings".
func errInconsistentPasswords(found []akaSecret) error {
	addrs := make([]string, len(found))
	for i, f := range found {
		addrs[i] = f.addr
	}
	return fmt.Errorf("inconsistent password settings for %v", addrs)
}

// noPasswordExpected is the binkp "-" / empty convention for a
// configured peer with no secret: whatever it offers authenticates (never
// strongly — acceptSecret's triviality rule). Untrimmed on purpose: a
// whitespace secret keeps its byte-exact compare.
func noPasswordExpected(expected string) bool {
	return expected == "" || expected == "-"
}

func (s *Session) validatePassword() error {
	if len(s.config.Passwords) == 0 {
		// The lazy per-peer resolver owns the field when no static map
		// is configured.
		if s.config.ResolvePassword != nil || s.config.ResolvePasswordErr != nil {
			return s.validatePasswordResolved()
		}
		// No passwords configured - accept anything (NOT strong auth).
		s.stampAuth(AuthUnknownPeer, false)
		return nil
	}

	// Resolve EVERY announced address against the password map first, so
	// AKAs configured with differing secrets refuse the session (FTS-1026
	// §6.1) instead of first-match-wins authenticating.
	var found []akaSecret
	for _, addr := range s.remoteInfo.Addresses {
		exact := normalizeAddressExact(addr)
		if expected, ok := s.config.Passwords[exact]; ok {
			found = append(found, akaSecret{addr: addr, expected: expected})
			continue
		}
		normalized := normalizeAddress(addr)
		if expected, ok := s.config.Passwords[normalized]; ok {
			found = append(found, akaSecret{addr: addr, expected: expected})
		}
	}
	if inconsistentAKASecrets(found) {
		s.stampAuth(AuthInconsistentAKAs, true)
		return errInconsistentPasswords(found)
	}
	if len(found) > 0 {
		first := found[0]
		// "No password expected", exactly as on the resolver path: a
		// password-less caller answers our challenge with the digest of
		// "-" (binkd's convention), some older mailers with the
		// digest of "" — neither is a secret, so neither is compared.
		if noPasswordExpected(first.expected) || s.passwordMatches(first.expected) {
			s.acceptSecret(first.expected)
			return nil
		}
		s.logAuthMismatch(first.addr, first.expected, "map", first.addr)
		s.stampAuth(AuthBadSecret, true)
		return fmt.Errorf("bad password for %s", first.addr)
	}

	// Try wildcard
	if expected, ok := s.config.Passwords["*"]; ok {
		if noPasswordExpected(expected) || s.passwordMatches(expected) {
			s.acceptSecret(expected)
			return nil
		}
		s.logAuthMismatch("*", expected, "wildcard", "*")
		// A wrong guess against a wildcard secret is still a failed
		// credential attempt (budget-relevant); the peer itself is not
		// a configured link, so KnownPeer stays false.
		s.stampAuth(AuthBadSecret, false)
		return fmt.Errorf("bad password from %v", s.remoteInfo.Addresses)
	}

	// No matching address found in password map - reject if passwords are configured
	s.logAuthMismatch("", "", "none", "")
	s.stampAuth(AuthUnknownPeer, false)
	return fmt.Errorf("no password configured for %v", s.remoteInfo.Addresses)
}

// PasswordAnswer is one address's answer from
// SessionConfig.ResolvePasswords.
type PasswordAnswer struct {
	Expected string
	Known    bool
	Err      error
}

// validatePasswordResolved is the resolver auth path: the expected secret
// is looked up lazily per peer address via SessionConfig.ResolvePassword
// rather than a static map:
//
//   - a configured peer (known) with an empty/"-" secret AUTHENTICATES (the
//     "no password expected" convention) → pwValidated, never strong;
//   - a configured peer whose offered M_PWD matches a non-trivial secret →
//     pwValidated + strongAuth (passwordMatches handles CRAM-MD5 vs plaintext);
//   - a configured peer with a non-trivial secret that does NOT match →
//     rejected (M_ERR via the Handshake caller);
//   - an UNKNOWN peer (no configured link for any announced address) → accepted
//     at the binkp layer (no secret to check), NEITHER pwValidated nor strong;
//     the caller decides after the handshake whether to keep it.
func (s *Session) validatePasswordResolved() error {
	// Prefer the error-aware lookup when wired: a store failure must
	// refuse the session softly, not silently downgrade a configured
	// peer to "unknown" (which non-strict listeners would then accept
	// unauthenticated).
	lookup := func(addr string) (string, bool, error) {
		if s.config.ResolvePasswordErr != nil {
			return s.config.ResolvePasswordErr(addr)
		}
		pw, known := s.config.ResolvePassword(addr)
		return pw, known, nil
	}
	// Resolve EVERY announced address first: AKAs that resolve to links
	// with differing secrets refuse the session (FTS-1026 §6.1) instead of
	// first-match-wins authenticating against the weakest one. A multi-AKA
	// link resolves each of its addresses to the same secret and passes.
	var bulk []PasswordAnswer
	if s.config.ResolvePasswords != nil {
		bulk = s.config.ResolvePasswords(s.remoteInfo.Addresses)
		if len(bulk) != len(s.remoteInfo.Addresses) {
			bulk = nil // not an answer per address: ask one by one
		}
	}
	var found []akaSecret
	for i, addr := range s.remoteInfo.Addresses {
		var (
			expected string
			known    bool
			lerr     error
		)
		if bulk != nil {
			expected, known, lerr = bulk[i].Expected, bulk[i].Known, bulk[i].Err
		} else {
			expected, known, lerr = lookup(addr)
		}
		if lerr != nil {
			s.stampAuth(AuthResolverFailure, false)
			return fmt.Errorf("%w for %s: %v", errResolverFailure, addr, lerr)
		}
		if !known {
			continue
		}
		found = append(found, akaSecret{addr: addr, expected: expected})
	}
	if inconsistentAKASecrets(found) {
		s.stampAuth(AuthInconsistentAKAs, true)
		return errInconsistentPasswords(found)
	}
	if len(found) > 0 {
		first := found[0]
		// "No password configured" branch — accept regardless of what the
		// peer offered (binkp "-" / empty convention). pwOK but never
		// strong (acceptSecret's triviality rule guarantees that).
		// Untrimmed ""/"-" check matches ifcico's pwOK gate exactly.
		if noPasswordExpected(first.expected) {
			s.acceptSecret(first.expected)
			return nil
		}
		if s.passwordMatches(first.expected) {
			s.acceptSecret(first.expected)
			return nil
		}
		s.logAuthMismatch(first.addr, first.expected, "resolved", first.addr)
		s.stampAuth(AuthBadSecret, true)
		return fmt.Errorf("bad password for %s", first.addr)
	}
	// No configured link matched any announced address: accept at the binkp
	// layer (the strict-links gate runs post-handshake), not strong.
	s.stampAuth(AuthUnknownPeer, false)
	return nil
}

// logAuthMismatch is the DEBUG-level diagnostic surface for password
// validation failures. The peer's M_PWD payload, the challenge we issued,
// the expected digest, and the stored secret are logged ONLY when the
// operator explicitly opts in via SessionConfig.LogPlaintextAuth. By
// default it logs a redacted structural line instead, so enabling DEBUG
// never leaks credentials: the plaintext diagnostic is a separate opt-in,
// never on the default trace path.
func (s *Session) logAuthMismatch(addr, expected, mode, key string) {
	if s.logger == nil {
		return
	}
	received := strings.TrimSpace(s.remoteInfo.Password)
	challengeHex := hex.EncodeToString(s.cramChallenge)
	cramIssued := len(s.cramChallenge) > 0
	isCRAM := strings.HasPrefix(strings.ToUpper(received), "CRAM-")

	// Default path: structure only — no secrets, digests, or
	// challenge bytes. Enough to see WHICH match path failed and whether
	// the peer used CRAM, without exposing credentials.
	if !s.config.LogPlaintextAuth {
		s.logger.Debug("auth mismatch (secrets redacted; set LogPlaintextAuth to diagnose)",
			"match_mode", mode,
			"password_key", key,
			"remote_addrs", s.remoteInfo.Addresses,
			"our_addresses", s.config.Addresses,
			"cram_challenge_issued", cramIssued,
			"peer_sent_cram", isCRAM)
		return
	}

	// mode=="none" short-circuits BEFORE the CRAM branches: with no
	// password-map entry selected, hashing an empty `expected` would
	// produce a misleading expected_digest. Log only what's
	// meaningful here.
	if mode == "none" {
		s.logger.Debug("auth mismatch (no password-map entry for peer)",
			"match_mode", mode,
			"remote_addrs", s.remoteInfo.Addresses,
			"our_addresses", s.config.Addresses,
			"cram_challenge_issued", cramIssued,
			"challenge_hex", challengeHex,
			"received_payload", received)
		return
	}

	base := []any{
		"address", addr,
		"match_mode", mode,
		"password_key", key,
		"remote_addrs", s.remoteInfo.Addresses,
		"our_addresses", s.config.Addresses,
		"cram_challenge_issued", cramIssued,
		"challenge_hex", challengeHex,
		"stored_password", expected,
	}

	switch {
	case isCRAM && cramIssued:
		// Compute the digest WE expected, using the algorithm the peer named
		// in its token (MD5 or SHA1) so the diff is meaningful for either.
		expectedDigest := "(unrecognised CRAM algorithm)"
		if alg, _, ok := splitCRAMToken(strings.Fields(received)[0]); ok {
			if _, _, supported := cramHash(alg); supported {
				expectedDigest = cramComputeDigest(alg, expected, s.cramChallenge)
			}
		}
		s.logger.Debug("auth mismatch (peer sent CRAM, challenge issued)",
			append(base,
				"received_digest", received,
				"expected_digest", expectedDigest)...)
	case isCRAM && !cramIssued:
		s.logger.Debug("auth mismatch (peer sent CRAM but no challenge was issued — diff inconclusive)",
			append(base, "received_digest", received)...)
	default:
		s.logger.Debug("auth mismatch (peer sent plaintext M_PWD)",
			append(base, "received_password", received)...)
	}
}

func (s *Session) generateCRAMChallenge() (string, error) {
	challenge := make([]byte, 16)
	if _, err := rand.Read(challenge); err != nil {
		return "", err
	}
	s.cramChallenge = challenge
	return hex.EncodeToString(challenge), nil
}

func (s *Session) passwordMatches(expected string) bool {
	pwd := strings.TrimSpace(s.remoteInfo.Password)
	// A CRAM response is "CRAM-<alg>-<hexdigest>" — match the generic
	// "CRAM-" prefix (not just MD5) so a peer answering our challenge
	// with CRAM-SHA1 is verified too. validateCRAM rejects any
	// unrecognised algorithm, so a literal plaintext that merely starts
	// "CRAM-" still fails closed rather than authenticating spuriously.
	if strings.HasPrefix(strings.ToUpper(pwd), "CRAM-") {
		return s.validateCRAM(expected, pwd)
	}
	// FTS-1026: binkp session password is case-SENSITIVE.
	return pwd == expected
}

// validateCRAM verifies a peer's "CRAM-<alg>-<hexdigest>" M_PWD against the
// challenge we issued, using whichever algorithm the peer named (MD5 or SHA1). The algorithm is read off the token rather than assumed, so the
// same code path validates a binkd peer answering CRAM-MD5 and a SHA1-capable
// peer answering CRAM-SHA1 to our (MD5-only) offer.
func (s *Session) validateCRAM(expected, pwd string) bool {
	if len(s.cramChallenge) == 0 {
		return false
	}
	fields := strings.Fields(pwd)
	if len(fields) == 0 {
		return false
	}
	alg, digestHex, ok := splitCRAMToken(fields[0])
	if !ok {
		return false
	}
	newHash, _, supported := cramHash(alg)
	if !supported {
		return false
	}
	got, err := hex.DecodeString(digestHex)
	if err != nil {
		return false
	}
	mac := hmac.New(newHash, []byte(expected))
	mac.Write(s.cramChallenge)
	return hmac.Equal(got, mac.Sum(nil))
}

// splitCRAMToken parses a "CRAM-<alg>-<hexdigest>" M_PWD token into its
// algorithm and hex-digest halves, splitting on the final '-' (the digest is
// hex, the algorithm name has no '-'). ok is false if the token is not a
// CRAM- token or carries no digest segment.
func splitCRAMToken(token string) (alg, digestHex string, ok bool) {
	if !strings.HasPrefix(strings.ToUpper(token), "CRAM-") {
		return "", "", false
	}
	rest := token[len("CRAM-"):]
	dash := strings.LastIndex(rest, "-")
	if dash < 0 {
		return "", "", false
	}
	return rest[:dash], rest[dash+1:], true
}
