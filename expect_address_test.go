package binkp

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// runDial drives HandshakeClient against a scripted answerer that
// presents the given M_ADR, and returns the frame types the dialer sent
// after its own M_ADR, plus the handshake's result.
func runDial(t *testing.T, expect, presented string) (sent []uint8, err error) {
	t.Helper()
	sc, pc := loopbackPair(t)
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2@testnet"}
	cfg.SessionPassword = "secret"
	cfg.PostADRPeek = 20 * time.Millisecond
	cfg.HandshakeTimeout = 5 * time.Second
	cfg.ExpectAddress = expect
	cl := NewSession(pc, cfg)

	done := make(chan error, 1)
	go func() { done <- cl.HandshakeClient() }()

	_, _ = sc.Write(cmdBytes(M_ADR, presented))
	seenOurADR := false
	_ = sc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		f, rerr := ReadFrame(sc)
		if rerr != nil {
			break
		}
		if !f.Command {
			continue
		}
		if !seenOurADR {
			seenOurADR = f.Type == M_ADR
			continue
		}
		sent = append(sent, f.Type)
		if f.Type == M_PWD {
			_, _ = sc.Write(cmdBytes(M_OK, "non-secure"))
			break
		}
		if f.Type == M_ERR {
			break
		}
	}
	err = <-done
	_ = sc.Close()
	return sent, err
}

// FTS-1026 S4: the answering system must present the address that was
// called. If it does not, the dialer says so with M_ERR and sends no
// password response.
func TestDialEndsWithMERRWhenTheAnswererIsNotTheSystemCalled(t *testing.T) {
	sent, err := runDial(t, "999:1/1@testnet", "999:9/9@testnet 999:9/10@testnet")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrWrongSystem), "got %v", err)
	assert.Equal(t, []uint8{M_ERR}, sent, "M_ERR and nothing else — above all no M_PWD")
}

// The called address anywhere in the presented list is enough, in any
// of its spellings: with or without the domain, with or without ".0".
func TestDialProceedsWhenTheCalledAddressIsPresented(t *testing.T) {
	for _, presented := range []string{
		"999:1/1@testnet",
		"999:9/9@testnet 999:1/1@testnet 999:9/10@testnet",
		"999:1/1",
		"999:1/1.0@TESTNET",
		"999:01/001@testnet", // numbers, not text
	} {
		sent, err := runDial(t, "999:1/1@testnet", presented)
		require.NoError(t, err, presented)
		assert.Equal(t, []uint8{M_PWD}, sent, presented)
	}
	// A point of the called node is a different system.
	_, err := runDial(t, "999:1/1@testnet", "999:1/1.5@testnet")
	assert.True(t, errors.Is(err, ErrWrongSystem))
}

// No expected address, no check: a caller that does not say whom it
// called gets the old behaviour.
func TestDialWithoutAnExpectedAddressChecksNothing(t *testing.T) {
	sent, err := runDial(t, "", "999:9/9@testnet")
	require.NoError(t, err)
	assert.Equal(t, []uint8{M_PWD}, sent)
}

// A different explicit domain is a different system: no password
// response for it either.
func TestDialEndsWhenOnlyAnotherDomainIsPresented(t *testing.T) {
	sent, err := runDial(t, "999:1/1@testnet", "999:1/1@othernet")
	assert.True(t, errors.Is(err, ErrWrongSystem), "got %v", err)
	assert.Equal(t, []uint8{M_ERR}, sent)

	// A 4D address on either side still matches.
	sent, err = runDial(t, "999:1/1", "999:1/1@othernet")
	require.NoError(t, err)
	assert.Equal(t, []uint8{M_PWD}, sent)
}

// The M_ERR is the session's LAST frame: Close adds no M_EOB behind a
// terminal error.
func TestWrongSystemMERRIsTheLastFrame(t *testing.T) {
	sc, pc := loopbackPair(t)
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2@testnet"}
	cfg.SessionPassword = "secret"
	cfg.HandshakeTimeout = 5 * time.Second
	cfg.ExpectAddress = "999:1/1@testnet"
	cl := NewSession(pc, cfg)

	done := make(chan error, 1)
	go func() {
		err := cl.HandshakeClient()
		_ = cl.Close()
		done <- err
	}()
	_, _ = sc.Write(cmdBytes(M_ADR, "999:9/9@testnet"))

	var after []uint8
	seenOurADR := false
	_ = sc.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		f, err := ReadFrame(sc)
		if err != nil {
			break // the dialer closed
		}
		if !f.Command {
			continue
		}
		if !seenOurADR {
			seenOurADR = f.Type == M_ADR
			continue
		}
		after = append(after, f.Type)
	}
	assert.True(t, errors.Is(<-done, ErrWrongSystem))
	assert.Equal(t, []uint8{M_ERR}, after, "M_ERR, then the connection closes — no M_EOB")
}

// A long presented list is not echoed whole into the error.
func TestWrongSystemErrorIsBounded(t *testing.T) {
	var list []string
	for i := 0; i < 256; i++ {
		list = append(list, "999:9/"+strconv.Itoa(i))
	}
	_, err := runDial(t, "999:1/1@testnet", strings.Join(list, " "))
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 400)
	assert.Contains(t, err.Error(), "+248 more")
}

// What is not an address by the FTN rules cannot be the one called —
// the same rules the rest of the mailer parses presented addresses by,
// so a token it would drop is not accepted here either. Each bad token
// is tested against ITSELF: it must match nothing, not even its own
// spelling, or the rule that rejects it is not doing the work.
func TestPresentsAddressUsesTheFTNAddressRules(t *testing.T) {
	over := fmt.Sprintf("%d", 32768)
	for _, bad := range []string{
		"999:1/1@",                                                              // "@" with no domain
		"999:1/1@test.net",                                                      // a dot is not a domain character
		"999:1/1@a@b",                                                           //
		over + ":1/1", "999:" + over + "/1", "999:1/" + over, "999:1/1." + over, // past the 15-bit space
		fmt.Sprintf("%d:1/1", 0), "999:0/1", // zone and net start at 1
		"1/1",         // no zone
		"999:1/1.",    // empty point
		"999:1/1.2.3", //
		"999:1/-1", "999:1/1x", "+999:1/1",
		"",
	} {
		assert.False(t, presentsAddress([]string{bad}, bad), "%q must match nothing, itself included", bad)
		assert.False(t, presentsAddress([]string{bad}, "999:1/1"), "%q against a 4D expectation", bad)
	}

	const want = "999:1/1@testnet"
	for _, presented := range []string{
		"999:1/1", " 999:1/1 ", "999:1/1.0", "999:01/001@TestNet", "999:1/1@testnet",
	} {
		assert.True(t, presentsAddress([]string{presented}, want), "%q", presented)
	}
	// The edges of the legal space match themselves.
	top := fmt.Sprintf("%d", 32767)
	for _, ok := range []string{"999:1/0", top + ":" + top + "/" + top + "." + top, "999:1/1@a_b~c-d"} {
		assert.True(t, presentsAddress([]string{ok}, ok), "%q", ok)
	}
}

// The peer's text is quoted in the error: whatever it presented cannot
// read as one of the phrases a permanent failure is recognised by, and
// an empty list is said in words.
func TestWrongSystemErrorQuotesWhatWasPresented(t *testing.T) {
	_, err := runDial(t, "999:1/1@testnet", "bad password server rejected")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "bad password")
	assert.NotContains(t, err.Error(), "server rejected")
	assert.Contains(t, err.Error(), `"bad" "password"`)

	_, err = runDial(t, "999:1/1@testnet", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "presented no address")
}

// The check runs as soon as the M_ADR is in — before the peek for a
// late challenge, and so before anything else the answerer says. A
// wrong system that follows its M_ADR with M_BSY is reported as the
// wrong system, not as a busy one.
func TestWrongSystemIsDecidedBeforeAnythingElseIsRead(t *testing.T) {
	sc, pc := loopbackPair(t)
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2@testnet"}
	cfg.PostADRPeek = 500 * time.Millisecond
	cfg.HandshakeTimeout = 5 * time.Second
	cfg.ExpectAddress = "999:1/1@testnet"
	cl := NewSession(pc, cfg)
	done := make(chan error, 1)
	go func() { done <- cl.HandshakeClient() }()
	go func() { // swallow what the dialer sends
		buf := make([]byte, 4096)
		for {
			if _, err := sc.Read(buf); err != nil {
				return
			}
		}
	}()
	_, _ = sc.Write(append(cmdBytes(M_ADR, "999:9/9@testnet"), cmdBytes(M_BSY, "busy")...))
	err := <-done
	_ = sc.Close()
	assert.True(t, errors.Is(err, ErrWrongSystem), "got %v", err)
}

// One presented token of any size is still cut short in the error.
func TestWrongSystemErrorCutsALongToken(t *testing.T) {
	_, err := runDial(t, "999:1/1@testnet", strings.Repeat("9", 30000))
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 300)
}
