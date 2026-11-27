package binkp

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestFileSinkStreamsToDiskAndHandsOffPath(t *testing.T) {
	dir := t.TempDir()
	fs, err := newFileSink(dir)
	require.NoError(t, err)

	// Multi-write, larger than any single buffer, to exercise the streaming path.
	body := bytes.Repeat([]byte("packed-message-bytes;"), 50000) // ~1 MB
	half := len(body) / 2
	n1, err := fs.Write(body[:half])
	require.NoError(t, err)
	n2, err := fs.Write(body[half:])
	require.NoError(t, err)
	require.Equal(t, len(body), n1+n2)

	data, path, err := fs.Finalize()
	require.NoError(t, err)
	require.Nil(t, data, "disk sink hands off a path, never RAM bytes")
	require.NotEmpty(t, path)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.True(t, bytes.Equal(body, got), "streamed file content must round-trip")

	// Close after Finalize is a no-op: the handed-off file is owned by the consumer.
	require.NoError(t, fs.Close())
	_, err = os.Stat(path)
	require.NoError(t, err, "Close after Finalize must NOT remove the handed-off file")
	_ = os.Remove(path)
}

func TestFileSinkTruncateResumesCorrectly(t *testing.T) {
	dir := t.TempDir()
	fs, err := newFileSink(dir)
	require.NoError(t, err)
	_, _ = fs.Write([]byte("hello world tail"))
	require.NoError(t, fs.TruncateTo(5))
	_, _ = fs.Write([]byte("XYZ"))
	_, path, err := fs.Finalize()
	require.NoError(t, err)
	got, _ := os.ReadFile(path)
	assert.Equal(t, "helloXYZ", string(got))
	_ = os.Remove(path)

	// TruncateTo past the written length is rejected.
	fs2, _ := newFileSink(dir)
	_, _ = fs2.Write([]byte("abc"))
	assert.Error(t, fs2.TruncateTo(10))
	_ = fs2.Close()
}

func TestFileSinkAbortRemovesTemp(t *testing.T) {
	dir := t.TempDir()
	fs, err := newFileSink(dir)
	require.NoError(t, err)
	p := fs.path
	_, _ = fs.Write([]byte("partial body, never finalized"))
	require.NoError(t, fs.Close()) // abort

	_, statErr := os.Stat(p)
	assert.True(t, os.IsNotExist(statErr), "an aborted (non-finalized) fileSink must remove its temp")
}

func TestOpenSinkPrefersDiskWhenSpoolConfigured(t *testing.T) {
	dir := t.TempDir()
	s := &Session{config: SessionConfig{ReceiveSpoolDir: dir}, logger: slog.Default()}

	// No PartialStore, no peer key → the non-resume fallback. With a spool dir
	// it must be disk-backed (Finalize returns a path), NOT the in-RAM ramSink.
	sink, have, persistent, err := s.openSink("anon.pkt", 1024, 0)
	require.NoError(t, err)
	require.Equal(t, int64(0), have)
	require.False(t, persistent)
	_, _ = sink.Write([]byte("hi"))
	data, path, err := sink.Finalize()
	require.NoError(t, err)
	assert.Nil(t, data)
	assert.NotEmpty(t, path, "anonymous receive with a spool dir streams to disk, not RAM")
	_ = sink.Close()
	_ = os.Remove(path)
}

func TestOpenSinkFallsBackToRAMWithoutSpool(t *testing.T) {
	s := &Session{config: SessionConfig{}, logger: slog.Default()}
	sink, _, persistent, err := s.openSink("x.pkt", 10, 0)
	require.NoError(t, err)
	require.False(t, persistent)
	_, _ = sink.Write([]byte("hi"))
	data, path, ferr := sink.Finalize()
	require.NoError(t, ferr)
	assert.Empty(t, path)
	assert.Equal(t, "hi", string(data), "no spool dir → legacy in-RAM ramSink")
	var _ io.Writer = sink
}

// A configured-but-unusable spool dir must NOT silently degrade to the in-RAM
// ramSink: that would reopen the bounded-memory hole for a large anonymous/raw
// PKT under exactly the disk-failure case. openSink returns an error + nil sink
// so the caller declines the file (M_SKIP) before any ACK.
func TestOpenSinkAbortsWhenSpoolDirUnusable(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	s := &Session{config: SessionConfig{ReceiveSpoolDir: missing}, logger: slog.Default()}
	sink, _, _, err := s.openSink("anon.pkt", 1024, 0)
	require.Error(t, err, "a configured spool dir that cannot back a temp file must error, not fall back to RAM")
	assert.Nil(t, sink, "no sink on a spool-dir failure — the caller must decline, not buffer in RAM")
}
