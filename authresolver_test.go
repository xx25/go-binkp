package binkp

import (
	"testing"
	"time"
)

// runResolverHandshake drives a server-side Handshake whose expected
// password is supplied by the lazy ResolvePassword hook (the transport
// AuthResolver path), with a client that announces clientAddr and offers
// clientPwd as a plaintext M_PWD. It returns the server Handshake error and
// the session's two auth verdicts. Threads a resolver into binkp's
// server-side password lookup.
func runResolverHandshake(t *testing.T, resolve func(string) (string, bool), clientAddr, clientPwd string) (serverErr error, pwValidated, strong bool) {
	t.Helper()
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		Version:          "Test/1.0",
		HandshakeTimeout: 5 * time.Second,
		ResolvePassword:  resolve, // Passwords map left empty → resolver path
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	go func() {
		// Drain the server preamble up to its M_ADR.
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}
		// Send our identity + a plaintext M_PWD.
		for _, f := range []*Frame{
			CmdNUL("SYS", "RemoteBBS"),
			CmdNUL("VER", "RemoteMailer/1.0"),
			CmdADR(clientAddr),
			CmdPWD(clientPwd),
		} {
			if err := WriteFrame(clientConn, f); err != nil {
				return
			}
		}
		_, _ = ReadFrame(clientConn) // M_OK or M_ERR — drain so the server write completes
	}()

	serverErr = session.Handshake()
	return serverErr, session.PasswordValidated(), session.StrongAuthenticated()
}

// TestAuthResolverCRAMRoundTrip proves the resolver path OFFERS an
// OPT CRAM-MD5-* challenge (the security-relevant sendOurInfo gate now also
// fires for a ResolvePassword resolver, not just a static map) and that a
// CRAM-MD5 response computed from the resolved secret validates → strong.
func TestAuthResolverCRAMRoundTrip(t *testing.T) {
	const secret = "s3cret"
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		Version:          "Test/1.0",
		HandshakeTimeout: 5 * time.Second,
		ResolvePassword:  func(string) (string, bool) { return secret, true },
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	sawChallenge := make(chan bool, 1)
	go func() {
		var challenge []byte
		var alg string
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				sawChallenge <- false
				return
			}
			if frame.Command && frame.Type == M_NUL {
				if key, val := ParseNUL(frame.Data); key == "OPT" {
					if c, a, ok := extractCRAMChallenge(val); ok {
						challenge, alg = c, a
					}
				}
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}
		sawChallenge <- len(challenge) > 0
		// Compute the CRAM response from the same secret via the production
		// client helper (MD5, the only algorithm we offer),
		// and complete the handshake.
		client := &Session{config: SessionConfig{SessionPassword: secret}, cramChallenge: challenge, cramAlg: alg}
		for _, f := range []*Frame{
			CmdNUL("SYS", "RemoteBBS"),
			CmdADR("999:1/1042@fidonet"),
			CmdPWD(client.computePasswordResponse()),
		} {
			if err := WriteFrame(clientConn, f); err != nil {
				return
			}
		}
		_, _ = ReadFrame(clientConn) // M_OK
	}()

	err := session.Handshake()
	require.NoError(t, err)
	assert.True(t, <-sawChallenge, "resolver path must offer an OPT CRAM challenge")
	assert.True(t, session.StrongAuthenticated(), "a valid CRAM response must authenticate strongly")
	assert.True(t, session.PasswordValidated())
}

// TestAuthResolverMatch: a configured peer offering the correct non-trivial
// secret authenticates AND is strong.
func TestAuthResolverMatch(t *testing.T) {
	resolve := func(addr string) (string, bool) {
		if addr == "999:1/1042@fidonet" {
			return "s3cret", true
		}
		return "", false
	}
	err, pwOK, strong := runResolverHandshake(t, resolve, "999:1/1042@fidonet", "s3cret")
	require.NoError(t, err)
	assert.True(t, pwOK, "matched configured secret must set PasswordValidated")
	assert.True(t, strong, "a non-trivial matched secret must set StrongAuthenticated")
}

// TestAuthResolverBadPassword: a configured peer offering the wrong secret is
// rejected (the server emits M_ERR and Handshake errors).
func TestAuthResolverBadPassword(t *testing.T) {
	resolve := func(string) (string, bool) { return "right", true }
	err, pwOK, strong := runResolverHandshake(t, resolve, "999:1/1042@fidonet", "wrong")
	require.Error(t, err, "a configured peer with a wrong password must be rejected")
	assert.False(t, pwOK)
	assert.False(t, strong)
}

// TestAuthResolverUnknownPeerAccepted: an unconfigured peer (resolver returns
// known=false for every address) is accepted at the binkp layer — neither
// validated nor strong — leaving the post-handshake strict-links gate to
// judge, exactly as the ifcico path does.
func TestAuthResolverUnknownPeerAccepted(t *testing.T) {
	resolve := func(string) (string, bool) { return "", false }
	err, pwOK, strong := runResolverHandshake(t, resolve, "999:9/1@fidonet", "whatever")
	require.NoError(t, err, "an unknown peer must be accepted at the binkp layer (strict-links decides later)")
	assert.False(t, pwOK, "an unknown peer was not validated against any configured secret")
	assert.False(t, strong)
}

// TestAuthResolverNoPasswordConfigured: a configured peer whose secret is the
// empty/"-" "no password" convention authenticates (PasswordValidated) but is
// never strong, regardless of what the peer offered.
func TestAuthResolverNoPasswordConfigured(t *testing.T) {
	for _, expected := range []string{"", "-"} {
		resolve := func(string) (string, bool) { return expected, true }
		err, pwOK, strong := runResolverHandshake(t, resolve, "999:1/1042@fidonet", "-")
		require.NoError(t, err)
		assert.True(t, pwOK, "no-password configured peer authenticates (expected=%q)", expected)
		assert.False(t, strong, "the no-password branch is never strong (expected=%q)", expected)
	}
}
