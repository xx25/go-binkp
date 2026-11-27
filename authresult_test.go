package binkp

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// runTypedHandshake drives a server-side resolver-path Handshake like
// runResolverHandshake, but with the error-aware lookup wired and the
// peer's post-M_PWD frame captured, so the typed-verdict tests can
// assert BOTH the AuthResult and what actually went on the wire.
func runTypedHandshake(t *testing.T, resolveErr func(string) (string, bool, error),
	clientAddr, clientPwd string) (serverErr error, res AuthResult, lastFrame *Frame) {
	t.Helper()
	config := SessionConfig{
		Addresses:          []string{"999:1/469@fidonet"},
		SystemName:         "TestBBS",
		Version:            "Test/1.0",
		HandshakeTimeout:   5 * time.Second,
		ResolvePasswordErr: resolveErr,
	}
	session, clientConn := testSession(t, config)
	defer session.Close()
	defer clientConn.Close()

	frameCh := make(chan *Frame, 1)
	go func() {
		for i := 0; i < 10; i++ {
			frame, err := ReadFrame(clientConn)
			if err != nil {
				return
			}
			if frame.Command && frame.Type == M_ADR {
				break
			}
		}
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
		// The server's verdict frame (M_OK / M_ERR) — or nothing at all
		// on a soft refusal, where the read fails on close.
		if f, err := ReadFrame(clientConn); err == nil {
			frameCh <- f
		}
		close(frameCh)
	}()

	serverErr = session.Handshake()
	select {
	case f := <-frameCh:
		lastFrame = f
	case <-time.After(2 * time.Second):
	}
	return serverErr, session.AuthResult(), lastFrame
}

// TestAuthResultTyped pins the typed verdicts on the binkp resolver
// path: the machine-readable AuthResult mirrors — never rewords — the
// untyped wire behaviour, so no consumer has to parse M_ERR text.
func TestAuthResultTyped(t *testing.T) {
	const peer = "999:1/1042@fidonet"

	t.Run("strong match", func(t *testing.T) {
		err, res, last := runTypedHandshake(t,
			func(string) (string, bool, error) { return "s3cr3t", true, nil },
			peer, "s3cr3t")
		assert.NoError(t, err)
		assert.Equal(t, AuthStrong, res.Kind)
		assert.True(t, res.KnownPeer)
		assert.Contains(t, res.Advertised, peer)
		if assert.NotNil(t, last) {
			assert.Equal(t, uint8(M_OK), last.Type)
		}
	})

	t.Run("configured open (no password)", func(t *testing.T) {
		err, res, _ := runTypedHandshake(t,
			func(string) (string, bool, error) { return "", true, nil },
			peer, "whatever")
		assert.NoError(t, err)
		assert.Equal(t, AuthConfiguredOpen, res.Kind)
		assert.True(t, res.KnownPeer)
	})

	t.Run("bad secret keeps byte-identical M_ERR", func(t *testing.T) {
		err, res, last := runTypedHandshake(t,
			func(string) (string, bool, error) { return "s3cr3t", true, nil },
			peer, "wrong")
		assert.Error(t, err)
		assert.Equal(t, AuthBadSecret, res.Kind)
		assert.True(t, res.KnownPeer)
		if assert.NotNil(t, last) {
			assert.Equal(t, uint8(M_ERR), last.Type)
			assert.Equal(t, fmt.Sprintf("bad password for %s", peer), string(last.Data),
				"the M_ERR text must not change — only the typed verdict is new")
		}
	})

	t.Run("unknown peer accepted", func(t *testing.T) {
		err, res, last := runTypedHandshake(t,
			func(string) (string, bool, error) { return "", false, nil },
			peer, "anything")
		assert.NoError(t, err)
		assert.Equal(t, AuthUnknownPeer, res.Kind)
		assert.False(t, res.KnownPeer)
		if assert.NotNil(t, last) {
			assert.Equal(t, uint8(M_OK), last.Type)
		}
	})

	t.Run("resolver failure refuses softly — M_BSY, never M_ERR or the error text", func(t *testing.T) {
		err, res, last := runTypedHandshake(t,
			func(string) (string, bool, error) { return "", false, errors.New("db is on fire") },
			peer, "anything")
		assert.ErrorIs(t, err, errResolverFailure)
		assert.Equal(t, AuthResolverFailure, res.Kind)
		if assert.NotNil(t, last, "a lookup failure is answered, not a bare close") {
			assert.Equal(t, uint8(M_BSY), last.Type)
			assert.Equal(t, "busy, try later", string(last.Data))
		}
	})
}

// TestAuthResultDefaultsProtocolFailure pins the unset default: a
// session whose handshake never reached validation reports
// AuthProtocolFailure, not a zero-value credential verdict.
func TestAuthResultDefaultsProtocolFailure(t *testing.T) {
	s := &Session{}
	res := s.AuthResult()
	assert.Equal(t, AuthProtocolFailure, res.Kind)
	assert.False(t, res.KnownPeer)
}
