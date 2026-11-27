package binkp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// No size rule hangs on the name: a file called *.tic is offered to the
// same admission as any other file, whatever size it announces. (It is
// read as a stream downstream, so its size needs no number here.)
func TestATICIsNotDeclinedForItsSize(t *testing.T) {
	s := &Session{config: DefaultSessionConfig()}
	s.logger = perfLogger
	decide := func(name string, size int64) inboundDecision {
		d, _ := s.classifyInboundHeader(name, size, 1700000000)
		return d
	}
	for _, name := range []string{"a.tic", "A.TiC", "a.tic ", " a.tic", "a.zip"} {
		assert.Equal(t, inboundReceive, decide(name, 1<<40), "%q", name)
	}
}

// The name rule the pairing check still uses. The name is trimmed
// before the file is staged, so a padded name IS a .tic on disk.
func TestIsTICName(t *testing.T) {
	for _, name := range []string{"a.tic", "A.TiC", "a.tic ", "a.tic  ", "a.tic\t", "a.tic ", " a.tic"} {
		assert.True(t, isTICName(name), "%q", name)
	}
	for _, name := range []string{"a.zip", "a.tic.zip", "a.tİc", "tic"} {
		assert.False(t, isTICName(name), "%q", name)
	}
}

// The pairing check reads a TIC that was received onto disk as a
// stream from its file — a large one too, with the payload name at its
// very end, where a bounded read-back used to stop short of it.
func TestThePairingCheckReadsAHandedOffTICOfAnySize(t *testing.T) {
	s := &Session{config: DefaultSessionConfig()}
	s.logger = perfLogger
	s.SetRefuseFiles([]string{"nodelist.*"}, testRefuseMatcher())

	path := filepath.Join(t.TempDir(), "big.tic")
	body := "Area NODELIST\n" + strings.Repeat("Ldesc padding padding padding\n", 100_000) + "File NODELIST.Z01\n"
	require.Greater(t, len(body), 2<<20)
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))

	matched, names, hit := s.matchReceivedTIC(nil, path)
	require.True(t, hit)
	assert.Equal(t, "nodelist.z01", matched)
	assert.Equal(t, []string{"NODELIST.Z01"}, names)

	// In memory, as before.
	_, _, hit = s.matchReceivedTIC([]byte("Area X\nFile NODELIST.Z02\n"), "")
	assert.True(t, hit)
	_, _, hit = s.matchReceivedTIC([]byte("Area X\nFile other.zip\n"), "")
	assert.False(t, hit)
	// A path that is gone pairs with nothing; it is not an error.
	_, _, hit = s.matchReceivedTIC(nil, filepath.Join(t.TempDir(), "absent.tic"))
	assert.False(t, hit)
}
