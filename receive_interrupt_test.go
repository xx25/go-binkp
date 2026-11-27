package binkp

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

// FTS-1026 Table 4: a new M_FILE while a file is mid-body ends that
// receive. The receive-only loop used to log the M_FILE and keep
// reading, so the NEXT file's data completed the first one, which was
// then acknowledged and published as if it had arrived whole.
func TestReceiveFilesNewMFileMidBodyAbandonsTheFileInProgress(t *testing.T) {
	cfg := DefaultSessionConfig()
	cfg.Addresses = []string{"999:1/2"}
	cfg.TransferTimeout = 5 * time.Second
	var mu sync.Mutex
	terminals := map[string][]FileTerminal{}
	cfg.FileResult = func(fi FileInfo, ft FileTerminal) {
		mu.Lock()
		terminals[fi.Name] = append(terminals[fi.Name], ft)
		mu.Unlock()
	}
	srv, pc := handshakeAsCaller(t, cfg)

	type result struct {
		files []ReceivedFile
		err   error
	}
	done := make(chan result, 1)
	go func() { f, e := srv.ReceiveFiles(); done <- result{f, e} }()

	data := func(b string) []byte {
		var buf bytes.Buffer
		_ = WriteFrame(&buf, NewDataFrame([]byte(b)))
		return buf.Bytes()
	}
	go func() {
		_, _ = pc.Write(cmdBytes(M_FILE, "a.pkt 10 1700000000 0"))
		_, _ = pc.Write(data("AAAA"))
		_, _ = pc.Write(cmdBytes(M_FILE, "b.pkt 6 1700000000 0"))
		_, _ = pc.Write(data("BBBBBB")) // 4 + 6 would have completed a.pkt
		_, _ = pc.Write(cmdBytes(M_EOB, ""))
	}()

	// Every command frame we are sent, in order: the session's one
	// M_EOB (sent before it reads anything) and the M_GOT for b.pkt —
	// no M_GOT, M_SKIP or M_GET for the abandoned file.
	type cmd struct {
		typ  uint8
		data string
	}
	var cmds []cmd
	read := make(chan struct{})
	go func() {
		defer close(read)
		for {
			f, err := ReadFrame(pc)
			if err != nil {
				return
			}
			if f.Command {
				cmds = append(cmds, cmd{f.Type, string(f.Data)})
			}
		}
	}()

	var r result
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ReceiveFiles did not return")
	}
	require.NoError(t, r.err)
	_ = srv.Close() // ends the reader at a clean close, after everything written
	<-read
	assert.Equal(t, []cmd{{M_EOB, ""}, {M_GOT, "b.pkt 6 1700000000"}}, cmds,
		"only the whole file is acknowledged")
	require.Len(t, r.files, 1)
	assert.Equal(t, "b.pkt", r.files[0].Name)
	assert.Equal(t, []byte("BBBBBB"), r.files[0].Data)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []FileTerminal{FileAbandoned}, terminals["a.pkt"])
	assert.Equal(t, []FileTerminal{FileCompleted}, terminals["b.pkt"])
}
