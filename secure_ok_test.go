package binkp

import (
	"testing"
	"time"
)

// TestRecordRemoteOK pins the caller-side parse of the answerer's M_OK
// security argument (the binkd "secure" / "non-secure" convention).
// The negative forms must win over the bare "secure" substring, and an
// empty / unrecognised arg must leave the verdict unknown so the dialer
// falls back rather than mislabelling.
func TestRecordRemoteOK(t *testing.T) {
	cases := []struct {
		arg        string
		wantSecure bool
		wantKnown  bool
	}{
		{"secure", true, true},
		{"SECURE", true, true},
		{"  secure  ", true, true},
		{"non-secure", false, true},
		{"Non-Secure", false, true},
		{"insecure", false, true},
		{"", false, false},
		{"ok", false, false},
		{"garbage", false, false},
	}
	for _, c := range cases {
		s := &Session{}
		s.recordRemoteOK([]byte(c.arg))
		secure, known := s.SessionSecure()
		assert.Equal(t, c.wantKnown, known, "known for arg %q", c.arg)
		assert.Equal(t, c.wantSecure, secure, "secure for arg %q", c.arg)
	}
}

// TestCmdOKSecure verifies the answerer-side M_OK constructor emits the
// canonical wire text and round-trips back through the caller-side parser
// to the same verdict.
func TestCmdOKSecure(t *testing.T) {
	assert.Equal(t, "secure", string(CmdOKSecure(true).Data))
	assert.Equal(t, "non-secure", string(CmdOKSecure(false).Data))

	for _, want := range []bool{true, false} {
		s := &Session{}
		s.recordRemoteOK(CmdOKSecure(want).Data)
		got, known := s.SessionSecure()
		require.True(t, known, "round-trip verdict must be known (secure=%v)", want)
		assert.Equal(t, want, got)
	}
}

// TestSessionSecureLoopback runs a full client+server binkp handshake over
// TCP loopback and asserts the CALLER observes the answerer's M_OK verdict:
// a non-trivial shared secret yields a "secure" session; no password yields
// "non-secure". This is the end-to-end proof that the outbound side can now
// tell a password-protected session from an unprotected one.
func TestSessionSecureLoopback(t *testing.T) {
	t.Run("secure with shared password", func(t *testing.T) {
		serverConn, clientConn := loopbackPair(t)
		defer serverConn.Close()
		defer clientConn.Close()

		const password = "shared-secret"
		server := NewSession(serverConn, SessionConfig{
			Addresses:        []string{"999:1/469@fidonet"},
			SystemName:       "Server",
			HandshakeTimeout: 5 * time.Second,
			Passwords:        map[string]string{"999:1/1042@fidonet": password},
		})
		client := NewSession(clientConn, SessionConfig{
			Addresses:        []string{"999:1/1042@fidonet"},
			SystemName:       "Client",
			HandshakeTimeout: 5 * time.Second,
			SessionPassword:  password,
		})

		clientErr := make(chan error, 1)
		go func() { clientErr <- client.HandshakeClient() }()
		require.NoError(t, server.Handshake())
		require.NoError(t, <-clientErr)

		require.True(t, server.StrongAuthenticated(), "server must strong-auth the client")
		secure, known := client.SessionSecure()
		assert.True(t, known, "caller must observe the answerer's M_OK secure arg")
		assert.True(t, secure, "a password-protected session is secure")
	})

	t.Run("non-secure with no password", func(t *testing.T) {
		serverConn, clientConn := loopbackPair(t)
		defer serverConn.Close()
		defer clientConn.Close()

		server := NewSession(serverConn, SessionConfig{
			Addresses:        []string{"999:1/469@fidonet"},
			SystemName:       "Server",
			HandshakeTimeout: 5 * time.Second,
		})
		client := NewSession(clientConn, SessionConfig{
			Addresses:        []string{"999:1/1042@fidonet"},
			SystemName:       "Client",
			HandshakeTimeout: 5 * time.Second,
		})

		clientErr := make(chan error, 1)
		go func() { clientErr <- client.HandshakeClient() }()
		require.NoError(t, server.Handshake())
		require.NoError(t, <-clientErr)

		require.False(t, server.StrongAuthenticated(), "no configured secret → not strong")
		secure, known := client.SessionSecure()
		assert.True(t, known, "caller must observe the answerer's M_OK non-secure arg")
		assert.False(t, secure, "an unprotected session is not secure")
	})
}
