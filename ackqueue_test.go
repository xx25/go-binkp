package binkp

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

func ackN(i int, pad int) dpxAck {
	rf := ReceivedFile{Name: fmt.Sprintf("f%05d", i), Path: "/spool/x", Size: int64(i), Timestamp: 17}
	return dpxAck{
		frame: &Frame{Type: M_GOT, Command: true, Data: append([]byte(fmt.Sprintf("f%05d ", i)), bytes.Repeat([]byte{'n'}, pad)...)},
		file:  &rf,
	}
}

// Order survives the two tiers, memory stays inside its budget, and an
// interleaving of pushes and pops never reorders.
func TestAckQueueKeepsOrderAcrossMemoryAndFile(t *testing.T) {
	q := dpxAckQueue{dir: t.TempDir()}
	defer q.close()
	const n = 500
	next, want := 0, 0
	push := func(k int) {
		for i := 0; i < k; i++ {
			if next%7 == 0 {
				q.push(dpxAck{frame: &Frame{Type: M_SKIP, Command: true, Data: []byte(fmt.Sprintf("f%05d 1 2", next))}}) // control-only
			} else {
				q.push(ackN(next, 4096))
			}
			next++
		}
	}
	pop := func(k int) {
		for i := 0; i < k; i++ {
			front := q.front()
			require.NotNil(t, front)
			a, ok := q.pop()
			require.True(t, ok)
			require.Same(t, front, a.frame, "front is what pop removes")
			require.Contains(t, string(a.frame.Data), fmt.Sprintf("f%05d", want))
			if want%7 == 0 {
				require.Nil(t, a.file)
				require.Equal(t, uint8(M_SKIP), a.frame.Type)
			} else {
				require.NotNil(t, a.file)
				require.Equal(t, fmt.Sprintf("f%05d", want), a.file.Name)
				require.Equal(t, int64(want), a.file.Size)
				require.Equal(t, "/spool/x", a.file.Path)
			}
			want++
		}
	}
	push(n)
	require.NoError(t, q.err)
	assert.Equal(t, n, q.len())
	assert.LessOrEqual(t, q.memBytes, dpxAckMemBytes)
	assert.Greater(t, q.spilled, 0, "the overflow is in the file")
	pop(100)
	push(n)
	assert.LessOrEqual(t, q.memBytes, dpxAckMemBytes)
	pop(q.len())
	require.NoError(t, q.err)
	assert.Equal(t, next, want)
	assert.Zero(t, q.len())
	assert.Nil(t, q.front())
	_, ok := q.pop()
	assert.False(t, ok)

	// Caught up: the file starts over instead of growing all session.
	st, err := q.spill.Stat()
	require.NoError(t, err)
	assert.Zero(t, st.Size())
	push(3)
	pop(3)
}

// One acknowledgement larger than the whole budget still moves: the
// head is always in memory.
func TestAckQueueTakesAnEntryLargerThanTheBudget(t *testing.T) {
	q := dpxAckQueue{dir: t.TempDir()}
	defer q.close()
	q.push(ackN(0, 10))
	q.push(ackN(1, 2*dpxAckMemBytes))
	q.push(ackN(2, 10))
	for i := 0; i < 3; i++ {
		a, ok := q.pop()
		require.True(t, ok)
		require.Equal(t, fmt.Sprintf("f%05d", i), a.file.Name)
	}
	require.NoError(t, q.err)
}

// Teardown sees every unsent acknowledgement, the spilled ones too —
// each names a staged file that must be removed — and close removes the
// session file.
func TestAckQueueDrainReachesTheFileAndCloseRemovesIt(t *testing.T) {
	dir := t.TempDir()
	q := dpxAckQueue{dir: dir}
	const n = 300
	for i := 0; i < n; i++ {
		q.push(ackN(i, 4096))
	}
	require.Greater(t, q.spilled, 0)
	var seen []string
	q.drain(func(a dpxAck) { seen = append(seen, a.file.Name) })
	require.Len(t, seen, n)
	for i, name := range seen {
		require.Equal(t, fmt.Sprintf("f%05d", i), name)
	}
	assert.Zero(t, q.len())
	q.close()
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, left)
}

// A session file that cannot be written ends the session (err is what
// the coordinator returns) without losing sight of the acknowledgement:
// teardown still finds its file.
func TestAckQueueFileThatCannotBeCreatedIsReportedAndNothingIsLost(t *testing.T) {
	q := dpxAckQueue{dir: "/nonexistent/binkp-ackqueue-test"}
	defer q.close()
	const n = 300
	for i := 0; i < n; i++ {
		q.push(ackN(i, 4096))
	}
	require.Error(t, q.err)
	count := 0
	q.drain(func(dpxAck) { count++ })
	assert.Equal(t, n, count)
}

// A file name from the wire is not always UTF-8 (a legal \xHH escape
// decodes to any byte). It comes back from the session file byte for
// byte: published under another name, its reservation would never be
// released.
func TestAckQueueFileKeepsANonUTF8NameExactly(t *testing.T) {
	q := dpxAckQueue{dir: t.TempDir()}
	defer q.close()
	const name = "\xe0\xe1\x82\xff.pkt"
	const path = "/spool/\xfe\xfd"
	q.push(ackN(0, 2*dpxAckMemBytes)) // fills memory: what follows is spilled
	rf := ReceivedFile{Name: name, Path: path, Size: 7, Timestamp: 9, Data: []byte{0, 0xff, 0x80}}
	q.push(dpxAck{frame: &Frame{Type: M_GOT, Command: true, Data: []byte(name + " 7 9")}, file: &rf})
	require.Equal(t, 1, q.spilled)
	_, _ = q.pop()
	a, ok := q.pop()
	require.True(t, ok)
	require.NoError(t, q.err)
	assert.Equal(t, rf, *a.file)
	assert.Equal(t, []byte(name+" 7 9"), a.frame.Data)
}

// The queue is bounded as a whole: past dpxAckFileBytes waiting in the
// session file, the session is ended (ErrAckBacklog) — and every
// acknowledgement queued so far is still there for teardown.
func TestAckQueueBacklogEndsTheSession(t *testing.T) {
	q := dpxAckQueue{dir: t.TempDir()}
	defer q.close()
	pushed := 0
	for q.err == nil {
		q.push(ackN(pushed, 1<<20))
		pushed++
		require.Less(t, pushed, 200, "the bound must be reached")
	}
	assert.ErrorIs(t, q.err, ErrAckBacklog)
	assert.LessOrEqual(t, q.wr-q.rd, int64(dpxAckFileBytes))
	st, err := q.spill.Stat()
	require.NoError(t, err)
	assert.LessOrEqual(t, st.Size(), int64(dpxAckFileBytes))
	count := 0
	q.drain(func(dpxAck) { count++ })
	assert.Equal(t, pushed, count, "nothing queued is lost to teardown")
}
