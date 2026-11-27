package binkp

import "strings"

// AuthKind classifies how an inbound handshake's password validation
// concluded. It exists so no consumer ever infers an authentication
// outcome from error strings, and so a failure budget can charge exactly
// one kind (AuthBadSecret) and nothing else.
type AuthKind uint8

const (
	// AuthUnknownPeer: no advertised address resolved to a configured
	// peer. Never budget-charged.
	AuthUnknownPeer AuthKind = iota
	// AuthConfiguredOpen: a configured peer with a trivial or absent
	// password authenticated on that basis.
	AuthConfiguredOpen
	// AuthStrong: a configured peer matched a non-trivial secret.
	AuthStrong
	// AuthBadSecret: a configured peer presented the wrong non-trivial
	// secret. The ONLY kind a failure budget may charge.
	AuthBadSecret
	// AuthInconsistentAKAs: the advertised addresses resolve to
	// differing configured secrets — local configuration state, not
	// password guessing.
	AuthInconsistentAKAs
	// AuthProtocolFailure: the handshake died for reasons unrelated to
	// credentials (malformed frames, timeout).
	AuthProtocolFailure
	// AuthResolverFailure: the local secret lookup itself failed.
	// Never budget-charged.
	AuthResolverFailure
)

// String returns the stable lowercase label used in logs and counters.
func (k AuthKind) String() string {
	switch k {
	case AuthUnknownPeer:
		return "unknown-peer"
	case AuthConfiguredOpen:
		return "configured-open"
	case AuthStrong:
		return "strong"
	case AuthBadSecret:
		return "bad-secret"
	case AuthInconsistentAKAs:
		return "inconsistent-akas"
	case AuthProtocolFailure:
		return "protocol-failure"
	case AuthResolverFailure:
		return "resolver-failure"
	default:
		return "invalid"
	}
}

// AuthResult is the typed outcome of one inbound handshake. It never
// carries passwords, digests, or challenge material.
type AuthResult struct {
	Kind       AuthKind
	Advertised []string // the peer's claimed addresses; may be empty on protocol failure
	KnownPeer  bool     // at least one advertised address resolved to a configured peer
}

// isTrivialSecret reports whether p is the "no real password" value:
// empty or "-" after trimming. A trivial secret authenticates a
// configured peer but never counts as strong authentication.
func isTrivialSecret(p string) bool {
	trimmed := strings.TrimSpace(p)
	return trimmed == "" || trimmed == "-"
}
