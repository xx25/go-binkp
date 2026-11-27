package binkp

import (
	"testing"
	"time"
)

// TestSendFileMtimeStaysInSigned32Range pins the wire-side chokepoint for the
// M_FILE timestamp. binkd parses that field with strtoul and casts to `long`,
// which is 32 bits wherever Windows is — so a value at or above 2^31 reaches
// it NEGATIVE, its partial-file bookkeeping stops matching its own temp file,
// and it answers `M_ERR Local error saving file` after accepting the entire
// transfer. The row is then stuck: identical bytes reproduce the identical
// rejected timestamp on every retry. Measured against 999:4/5555.
//
// A genuine mtime cannot reach the ceiling before 2038, so the clamp only ever
// catches a synthesised or corrupt one — where a slightly wrong date beats
// mail that never moves.
func TestSendFileMtimeStaysInSigned32Range(t *testing.T) {
	const ceiling = int64(1<<31 - 1)
	for _, tc := range []struct {
		name string
		in   time.Time
		want int64
	}{
		{"ordinary mtime passes through", time.Unix(1_755_000_000, 0), 1_755_000_000},
		{"the ceiling itself passes through", time.Unix(ceiling, 0), ceiling},
	} {
		if got := sendFileMtime(FileToSend{Name: "x.mo0", Mtime: tc.in}); got != tc.want {
			t.Errorf("%s: sendFileMtime(%v) = %d, want %d", tc.name, tc.in.UTC(), got, tc.want)
		}
	}

	// Out-of-range values are replaced from the file's own bytes, and every
	// replacement still lands inside the safe range.
	for _, tc := range []struct {
		name string
		in   time.Time
	}{
		{"the live failure: a crc-derived 2047", time.Unix(2_442_455_006, 0)},
		{"far future", time.Unix(1<<40, 0)},
		{"epoch", time.Unix(0, 0)},
		{"negative", time.Unix(-5, 0)},
	} {
		got := sendFileMtime(FileToSend{Name: "x.mo0", Data: []byte("payload"), Mtime: tc.in})
		if got < 1 || got > ceiling {
			t.Errorf("%s: sendFileMtime = %d, want a positive value at or below %d", tc.name, got, ceiling)
		}
	}
	// The replacement must be CONTENT-derived, not a saturating constant: two
	// files with the same name and size but different bytes must not collapse
	// onto one (name, size, time) resume key, or a receiver may splice a
	// partial of one onto the other — a prefix from the first, a tail from the
	// second, and no error on either side. Both mtimes here are out of range,
	// as every real one will be after 2038.
	a := sendFileMtime(FileToSend{Name: "same.mo0", Data: []byte("AAAAAAAA"), Mtime: time.Unix(1<<40, 0)})
	b := sendFileMtime(FileToSend{Name: "same.mo0", Data: []byte("BBBBBBBB"), Mtime: time.Unix(1<<40+1, 0)})
	if a == b {
		t.Errorf("two different files both mapped to %d — the resume key collides", a)
	}
	if again := sendFileMtime(FileToSend{Name: "same.mo0", Data: []byte("AAAAAAAA"), Mtime: time.Unix(1<<40, 0)}); again != a {
		t.Errorf("identical bytes gave %d then %d — a resume across sessions needs stability", a, again)
	}

	// A zero Mtime still means "now", and now is inside the range.
	now := sendFileMtime(FileToSend{Name: "x.mo0"})
	if now < 1 || now > ceiling {
		t.Errorf("zero-Mtime fallback = %d, want a positive value below the ceiling", now)
	}
}
