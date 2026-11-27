package binkp

// FTS-1026 §6.1 / Table 2 R2: when the peer presents AKAs whose configured
// passwords differ, the answering side must refuse the session ("Report
// inconsistent password settings" + M_ERR) instead of authenticating against
// whichever AKA matches first. Covered for BOTH server-side ladders — the
// static password map and the transport AuthResolver path — plus a full
// handshake proving the refusal reaches the wire as M_ERR.

import (
	"testing"
	"time"
)

// TestValidatePasswordInconsistentAKAs — static-map ladder.
func TestValidatePasswordInconsistentAKAs(t *testing.T) {
	const (
		aka1 = "999:1/1042@fidonet"
		aka2 = "999:1/1043@fidonet"
	)

	t.Run("differing secrets refuse even when one matches", func(t *testing.T) {
		s := &Session{
			config: SessionConfig{Passwords: map[string]string{
				aka1: "alpha",
				aka2: "beta",
			}},
			remoteInfo: NodeInfo{Addresses: []string{aka1, aka2}, Password: "alpha"},
		}
		err := s.validatePassword()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inconsistent password settings")
		assert.False(t, s.PasswordValidated())
		assert.False(t, s.StrongAuthenticated())
	})

	t.Run("same secret across AKAs authenticates", func(t *testing.T) {
		s := &Session{
			config: SessionConfig{Passwords: map[string]string{
				aka1: "alpha",
				aka2: "alpha",
			}},
			remoteInfo: NodeInfo{Addresses: []string{aka1, aka2}, Password: "alpha"},
		}
		require.NoError(t, s.validatePassword())
		assert.True(t, s.StrongAuthenticated())
	})

	t.Run("trivial vs non-trivial is inconsistent", func(t *testing.T) {
		s := &Session{
			config: SessionConfig{Passwords: map[string]string{
				aka1: "-",
				aka2: "alpha",
			}},
			remoteInfo: NodeInfo{Addresses: []string{aka1, aka2}, Password: "alpha"},
		}
		err := s.validatePassword()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inconsistent password settings")
	})

	t.Run("trivial forms all mean no-password and agree", func(t *testing.T) {
		// The consistency check treats ""/"-" as the same no-password
		// value; the static-map ladder then still applies its historical
		// byte-exact match against the FIRST found entry ("" here).
		s := &Session{
			config: SessionConfig{Passwords: map[string]string{
				aka1: "",
				aka2: "-",
			}},
			remoteInfo: NodeInfo{Addresses: []string{aka1, aka2}, Password: ""},
		}
		require.NoError(t, s.validatePassword())
		assert.False(t, s.StrongAuthenticated())
	})

	t.Run("unlisted AKA alongside a configured one is fine", func(t *testing.T) {
		s := &Session{
			config: SessionConfig{Passwords: map[string]string{
				aka1: "alpha",
			}},
			remoteInfo: NodeInfo{Addresses: []string{aka1, "999:9/1@fidonet"}, Password: "alpha"},
		}
		require.NoError(t, s.validatePassword())
		assert.True(t, s.StrongAuthenticated())
	})
}

// TestValidatePasswordResolvedInconsistentAKAs — the AuthResolver ladder
// (the live prod inbound-binkp path).
func TestValidatePasswordResolvedInconsistentAKAs(t *testing.T) {
	const (
		aka1 = "999:1/1042@fidonet"
		aka2 = "999:1/1043@fidonet"
	)
	resolver := func(m map[string]string) func(string) (string, bool) {
		return func(addr string) (string, bool) {
			pw, ok := m[addr]
			return pw, ok
		}
	}

	t.Run("differing resolved secrets refuse", func(t *testing.T) {
		s := &Session{
			config:     SessionConfig{ResolvePassword: resolver(map[string]string{aka1: "alpha", aka2: "beta"})},
			remoteInfo: NodeInfo{Addresses: []string{aka1, aka2}, Password: "alpha"},
		}
		err := s.validatePassword()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inconsistent password settings")
		assert.False(t, s.PasswordValidated())
	})

	t.Run("multi-AKA link with one secret passes", func(t *testing.T) {
		s := &Session{
			config:     SessionConfig{ResolvePassword: resolver(map[string]string{aka1: "alpha", aka2: "alpha"})},
			remoteInfo: NodeInfo{Addresses: []string{aka1, aka2}, Password: "alpha"},
		}
		require.NoError(t, s.validatePassword())
		assert.True(t, s.StrongAuthenticated())
	})

	t.Run("no-password link plus unknown AKA passes", func(t *testing.T) {
		s := &Session{
			config:     SessionConfig{ResolvePassword: resolver(map[string]string{aka1: "-"})},
			remoteInfo: NodeInfo{Addresses: []string{aka1, aka2}, Password: "whatever"},
		}
		require.NoError(t, s.validatePassword())
		assert.True(t, s.PasswordValidated())
		assert.False(t, s.StrongAuthenticated())
	})
}

// TestHandshakeInconsistentAKAsSendsMERR proves the refusal reaches the
// wire: a peer announcing two AKAs that resolve to different secrets gets
// an M_ERR naming the inconsistency, and the server Handshake errors.
func TestHandshakeInconsistentAKAsSendsMERR(t *testing.T) {
	config := SessionConfig{
		Addresses:        []string{"999:1/469@fidonet"},
		SystemName:       "TestBBS",
		Version:          "Test/1.0",
		HandshakeTimeout: 5 * time.Second,
		ResolvePassword: func(addr string) (string, bool) {
			switch addr {
			case "999:1/1042@fidonet":
				return "alpha", true
			case "999:1/1043@fidonet":
				return "beta", true
			}
			return "", false
		},
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	gotERR := make(chan string, 1)
	go func() {
		// Drain the server preamble up to its M_ADR.
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				gotERR <- ""
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}
		for _, f := range []*Frame{
			CmdNUL("SYS", "RemoteBBS"),
			CmdADR("999:1/1042@fidonet", "999:1/1043@fidonet"),
			CmdPWD("alpha"), // matches aka1 — must still be refused
		} {
			if err := WriteFrame(clientConn, f); err != nil {
				gotERR <- ""
				return
			}
		}
		for {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				gotERR <- ""
				return
			}
			if frame.Command && frame.Type == M_ERR {
				gotERR <- string(frame.Data)
				return
			}
			if frame.Command && frame.Type == M_OK {
				gotERR <- "UNEXPECTED M_OK"
				return
			}
		}
	}()

	err := session.Handshake()
	require.Error(t, err, "inconsistent AKA passwords must fail the handshake")
	assert.Contains(t, err.Error(), "inconsistent password settings")
	wire := <-gotERR
	assert.Contains(t, wire, "inconsistent password settings",
		"the refusal must reach the peer as M_ERR")
}
