package binkp

import (
	"bytes"
	"testing"
	"time"
)

// FTS-1026: a receiver "MUST check received string to prevent number
// overflow and skip file if overflow". An M_FILE whose size cannot be
// held is answered with M_SKIP carrying the peer's own tokens, and the
// session goes on to receive the next file — in both receive loops.
func TestMFileNumberOverflowIsSkippedNotFatal(t *testing.T) {
	const huge = "99999999999999999999999999" // far past int64
	for name, run := range map[string]func(*Session) ([]ReceivedFile, error){
		"ReceiveFiles": func(s *Session) ([]ReceivedFile, error) { return s.ReceiveFiles() },
		"ExchangeFiles": func(s *Session) ([]ReceivedFile, error) {
			files, _, _, err := s.ExchangeFiles(nil)
			return files, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultSessionConfig()
			cfg.Addresses = []string{"999:1/2"}
			cfg.TransferTimeout = 10 * time.Second
			srv, pc := handshakeAsCaller(t, cfg)

			type result struct {
				files []ReceivedFile
				err   error
			}
			done := make(chan result, 1)
			go func() { f, e := run(srv); done <- result{f, e} }()

			_, _ = pc.Write(cmdBytes(M_FILE, "big.bin "+huge+" 1700000000 0"))
			_, _ = pc.Write(cmdBytes(M_FILE, "ok.bin 4 1700000000 0"))
			var data bytes.Buffer
			_ = WriteFrame(&data, NewDataFrame([]byte("abcd")))
			_, _ = pc.Write(data.Bytes())

			var skip, got string
			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			for skip == "" || got == "" {
				f, err := ReadFrame(pc)
				require.NoError(t, err, "the session must stay up (skip=%q got=%q)", skip, got)
				if !f.Command {
					continue
				}
				switch f.Type {
				case M_SKIP:
					skip = string(f.Data)
				case M_GOT:
					got = string(f.Data)
				case M_ERR:
					t.Fatalf("M_ERR: %s", f.Data)
				}
			}
			assert.Equal(t, "big.bin "+huge+" 1700000000", skip, "the peer's own tokens come back")
			assert.Equal(t, "ok.bin 4 1700000000", got)

			_, _ = pc.Write(cmdBytes(M_EOB, ""))
			_ = pc.Close()
			r := <-done
			require.NoError(t, r.err)
			require.Len(t, r.files, 1)
			assert.Equal(t, "ok.bin", r.files[0].Name)
		})
	}
}

// Only an overflow is a skip. A field that is not a number at all, or a
// negative one, is still a protocol error.
func TestParseFILEOverflowIsDistinguished(t *testing.T) {
	_, _, _, _, err := ParseFILE([]byte("a 99999999999999999999 1 0"))
	assert.ErrorIs(t, err, ErrFILEOverflow)
	_, _, _, _, err = ParseFILE([]byte("a 1 99999999999999999999 0"))
	assert.ErrorIs(t, err, ErrFILEOverflow)
	_, _, _, _, err = ParseFILE([]byte("a 1 1 99999999999999999999"))
	assert.ErrorIs(t, err, ErrFILEOverflow)
	for _, bad := range []string{"a x 1 0", "a -1 1 0", "a 1 1 -2", "a 1", "a 99999999999999999999x 1 0"} {
		_, _, _, _, err = ParseFILE([]byte(bad))
		require.Error(t, err, bad)
		assert.NotErrorIs(t, err, ErrFILEOverflow, bad)
	}
}

// An overflowing M_FILE that arrives while ANOTHER file is mid-body ends
// that file first (FTS-1026 Table 4: a new M_FILE abandons the receive
// in progress) and is then skipped. The skipped file's data must not be
// appended to the abandoned one and acknowledged as it.
func TestMFileOverflowMidBodyAbandonsTheFileInProgress(t *testing.T) {
	const huge = "99999999999999999999999999"
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = 5 * time.Second
	srv, pc := handshakeAsCaller(t, cfg)
	type result struct {
		files []ReceivedFile
		err   error
	}
	done := make(chan result, 1)
	go func() { f, _, _, e := srv.ExchangeFiles(nil); done <- result{f, e} }()

	frame := func(b []byte) []byte {
		var buf bytes.Buffer
		_ = WriteFrame(&buf, NewDataFrame(b))
		return buf.Bytes()
	}
	_, _ = pc.Write(cmdBytes(M_FILE, "a.pkt 10 1700000000 0"))
	_, _ = pc.Write(frame([]byte("AAAA")))
	_, _ = pc.Write(cmdBytes(M_FILE, "big.bin "+huge+" 1700000000 0"))
	_, _ = pc.Write(frame([]byte("BBBBBB"))) // big.bin's data: 4 + 6 would complete a.pkt
	_, _ = pc.Write(cmdBytes(M_EOB, ""))

	sawSkip := false
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		f, err := ReadFrame(pc)
		if err != nil {
			break
		}
		if !f.Command {
			continue
		}
		if f.Type == M_SKIP {
			sawSkip = sawSkip || string(f.Data) == "big.bin "+huge+" 1700000000"
		}
		if f.Type == M_GOT {
			t.Fatalf("M_GOT %q: a file was acknowledged that never arrived whole", f.Data)
		}
	}
	_ = pc.Close()
	r := <-done
	assert.True(t, sawSkip, "the overflowing offer is skipped")
	assert.Empty(t, r.files, "nothing is published")
}
