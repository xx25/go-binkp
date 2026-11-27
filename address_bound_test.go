package binkp

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func announce(n int) string {
	addrs := make([]string, n)
	for i := range addrs {
		addrs[i] = fmt.Sprintf("999:1/%d", i+1)
	}
	return strings.Join(addrs, " ")
}

// TestAnAddressListPastTheTripwireIsStillASession: the specification
// puts no bound on M_ADR, so a list past the tripwire is logged — by
// its size, not its contents — and the session goes on with the whole
// list, in order.
func TestAnAddressListPastTheTripwireIsStillASession(t *testing.T) {
	answer := func(t *testing.T, adr string) (srv *Session, logged string, err error) {
		t.Helper()
		var buf bytes.Buffer
		cfg := DefaultSessionConfig()
		cfg.Addresses = []string{"999:1/2"}
		cfg.HandshakeTimeout = 3 * time.Second
		cfg.Logger = slog.New(slog.NewTextHandler(&buf, nil))

		sc, pc := loopbackPair(t)
		defer pc.Close()
		srv = NewSession(sc, cfg)
		errc := make(chan error, 1)
		go func() {
			err := srv.Handshake()
			_ = srv.Close()
			errc <- err
		}()
		go func() {
			_, _ = pc.Write(cmdBytes(M_ADR, adr))
			_, _ = pc.Write(cmdBytes(M_PWD, "-"))
		}()
		commandsUntilClose(t, pc)
		err = <-errc
		return srv, buf.String(), err
	}
	const line = "unusually long announced address list"

	t.Run("one address past the tripwire", func(t *testing.T) {
		srv, logged, err := answer(t, announce(AddressListTripwire+1))
		require.NoError(t, err)
		got := srv.RemoteInfo().Addresses
		require.Len(t, got, AddressListTripwire+1)
		assert.Equal(t, "999:1/1", got[0])
		assert.Equal(t, fmt.Sprintf("999:1/%d", AddressListTripwire+1), got[len(got)-1])
		assert.Contains(t, logged, line)
		assert.Contains(t, logged, "addresses=257")
	})

	t.Run("many bytes in one address", func(t *testing.T) {
		long := "999:1/1@" + strings.Repeat("d", AddressListTripwireBytes)
		_, logged, err := answer(t, long)
		require.NoError(t, err)
		assert.Contains(t, logged, line)
	})

	t.Run("a list at the tripwire says nothing", func(t *testing.T) {
		_, logged, err := answer(t, announce(AddressListTripwire))
		require.NoError(t, err)
		assert.NotContains(t, logged, line)
	})
}

// TestTheCallerTakesAnAnswerersLongAddressList is the same rule on the
// dialling side: the list is not what ends the handshake.
func TestTheCallerTakesAnAnswerersLongAddressList(t *testing.T) {
	cc, pc := loopbackPair(t)
	defer pc.Close()
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.HandshakeTimeout = 3 * time.Second
	cli := NewSession(cc, cfg)

	errc := make(chan error, 1)
	go func() {
		err := cli.HandshakeClient()
		_ = cli.Close()
		errc <- err
	}()
	_, _ = pc.Write(cmdBytes(M_ADR, announce(AddressListTripwire+1)))
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, err := ReadFrame(pc)
		require.NoError(t, err, "the caller answers the list with its password, not with a close")
		if f.Command && f.Type == M_PWD {
			break
		}
	}
	_, _ = pc.Write(cmdBytes(M_OK, "non-secure"))
	go drain(pc)
	require.NoError(t, <-errc)
	assert.Len(t, cli.RemoteInfo().Addresses, AddressListTripwire+1)
}

func drain(c net.Conn) {
	buf := make([]byte, 4096)
	for {
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
}

// TestTheWholeListIsResolvedInOneCall pins that a bulk resolver, when
// wired, is the ONLY lookup the password check makes, and that its
// per-address answers decide the session as the single lookups would.
func TestTheWholeListIsResolvedInOneCall(t *testing.T) {
	type outcome struct {
		kind  AuthKind
		bulk  int64
		ones  int64
		err   error
		frame *Frame
	}
	answer := func(t *testing.T, answers func([]string) []PasswordAnswer, pwd string) outcome {
		t.Helper()
		var bulk, ones atomic.Int64
		cfg := DefaultSessionConfig()
		cfg.Addresses = []string{"999:1/2"}
		cfg.HandshakeTimeout = 3 * time.Second
		cfg.SkipCRAMChallenge = true
		cfg.ResolvePassword = func(string) (string, bool) { ones.Add(1); return "", false }
		cfg.ResolvePasswordErr = func(string) (string, bool, error) { ones.Add(1); return "", false, nil }
		cfg.ResolvePasswords = func(addrs []string) []PasswordAnswer {
			bulk.Add(1)
			return answers(addrs)
		}
		sc, pc := loopbackPair(t)
		defer pc.Close()
		srv := NewSession(sc, cfg)
		errc := make(chan error, 1)
		go func() {
			err := srv.Handshake()
			_ = srv.Close()
			errc <- err
		}()
		go func() {
			_, _ = pc.Write(cmdBytes(M_ADR, "999:1/10 999:1/20 999:1/30"))
			_, _ = pc.Write(cmdBytes(M_PWD, pwd))
		}()
		frames := commandsUntilClose(t, pc)
		err := <-errc
		o := outcome{kind: srv.AuthResult().Kind, bulk: bulk.Load(), ones: ones.Load(), err: err}
		if o.err != nil {
			o.frame = lastFrame(t, frames)
		}
		return o
	}

	t.Run("the second address is the configured one", func(t *testing.T) {
		o := answer(t, func(addrs []string) []PasswordAnswer {
			assert.Equal(t, []string{"999:1/10", "999:1/20", "999:1/30"}, addrs)
			return []PasswordAnswer{{}, {Expected: "secret", Known: true}, {}}
		}, "secret")
		require.NoError(t, o.err)
		assert.Equal(t, AuthStrong, o.kind)
		assert.Equal(t, int64(1), o.bulk)
		assert.Zero(t, o.ones, "no per-address lookup beside the bulk one")
	})

	t.Run("a wrong password is still refused", func(t *testing.T) {
		o := answer(t, func([]string) []PasswordAnswer {
			return []PasswordAnswer{{}, {Expected: "secret", Known: true}, {}}
		}, "guess")
		require.Error(t, o.err)
		assert.Equal(t, AuthBadSecret, o.kind)
		assert.Equal(t, uint8(M_ERR), o.frame.Type)
	})

	t.Run("differing secrets across the list are still refused", func(t *testing.T) {
		o := answer(t, func([]string) []PasswordAnswer {
			return []PasswordAnswer{{Expected: "one", Known: true}, {Expected: "two", Known: true}, {}}
		}, "one")
		require.Error(t, o.err)
		assert.Equal(t, AuthInconsistentAKAs, o.kind)
	})

	t.Run("one address's lookup error is try-later", func(t *testing.T) {
		o := answer(t, func([]string) []PasswordAnswer {
			return []PasswordAnswer{{}, {Err: fmt.Errorf("database is locked")}, {}}
		}, "secret")
		require.Error(t, o.err)
		assert.Equal(t, AuthResolverFailure, o.kind)
		assert.Equal(t, uint8(M_BSY), o.frame.Type)
		assert.NotContains(t, string(o.frame.Data), "database")
	})

	t.Run("an answer that is not one per address falls back", func(t *testing.T) {
		o := answer(t, func([]string) []PasswordAnswer { return nil }, "-")
		require.NoError(t, o.err)
		assert.Equal(t, int64(3), o.ones)
	})
}
