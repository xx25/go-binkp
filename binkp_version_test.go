package binkp

import (
	"fmt"
	"testing"
)

// TestParseBinkpVersionCorpus pins parseBinkpVersion against every VER
// banner in a corpus collected from real peers: each must read as it
// always has. The one that changes is WinPoint's, whose mailer name
// contains "BinkP/": it used to read 0.71, so a binkp/1.1 peer was
// treated as 1.0.
func TestParseBinkpVersionCorpus(t *testing.T) {
	cases := []struct {
		ver          string
		major, minor int
	}{
		// The zone's peers, unchanged.
		{"ENiGMA/0.4.0 binkp/1.1", 1, 1},
		{"BinktermPHP/1.10.7 binkp/1.1", 1, 1},
		{"BBBS/Li6 v4.10 Toy-7 binkp/1.0", 1, 0},
		{"mbcico/1.1.7.2/Linux-x86_64 binkp/1.1", 1, 1},
		{"Beemail/4.51/win32 binkp/1.1", 1, 1},
		{"jNode ver. 1.5 binkp/1.1", 1, 1},
		{"ftncico/0.25.0/GNU/Linux-x86_64 binkp/1.1", 1, 1},
		{"Mystic/1.12A48 binkp/1.0", 1, 0},
		{"qico-0.59.1/Linux-6.12.101+deb13-amd64-(x86_64) binkp/1.1", 1, 1},
		{"binkd/1.1a-115/Linux binkp/1.1", 1, 1},
		{"Taurus/5.101/16.02.2009, 19:33 (Winter)/Win32 binkp/1.1", 1, 1},
		{"networkb/5.8.1.3688 binkp/1.0", 1, 0},
		{"binkleyforce/0.27.1/linux-gnu binkp/1.1", 1, 1},
		{"BinkIT/2.42,JSBinkP/6,sbbs3.22a/Linux binkp/1.1", 1, 1},
		{"Radius/4.010/21.01.2005,13:56(Final-Release)/Win32 binkp/1.1", 1, 1},
		{"Internet Rex 2.31 Win32 (binkp/1.1)", 1, 1},
		{"Argus/3.210/ binkp/1.0", 1, 0},
		{"ginko/0.0.1/OpenBSD/x86_64 binkp/1.0", 1, 0},
		{"binkp-poll/0.1 binkp/1.0", 1, 0},

		// A mailer name containing "binkp/": the protocol token wins.
		{"TCMBinkP/0.71 binkp/1.1", 1, 1}, // WinPoint 419.0; was 0.71
		{"pcbbinkp/1.0 binkp/1.1", 1, 1},  // pcbirc's PCBoard binkp; was 1.0
		{"jbinkp/2.0 binkp/1.0", 1, 0},
		{"Foo BinkP/0.5 binkp/1.1", 1, 1}, // exact-case token before folded

		// The token, however it is dressed.
		{"binkp/1.1", 1, 1},
		{"fake binkp/1.1", 1, 1},
		{"BINKP/1.1", 1, 1},
		{"Mailer BinkP/1.1", 1, 1},
		{"Mailer [binkp/1.1]", 1, 1},
		{"Mailer,binkp/1.1", 1, 1},
		{"Mailer\tbinkp/1.1", 1, 1},
		{"Mailer binkp/1.1a", 1, 1},
		{"Mailer binkp/1.10", 1, 10},
		{"Mailer binkp/1.0/Linux", 1, 0},
		{"Mailer binkp/1.1 (binkp/1.0 compat)", 1, 1},
		// A token that does not fit an int is skipped, not fatal.
		{"binkp/99999999999999999999.1 binkp/1.1", 1, 1},

		// No token: the old rule, the first "binkp/X.Y" anywhere.
		{"Mailer/9(BinkP/1.1)", 1, 1},
		{"Mailer/9,BINKP/1.1", 1, 1},

		// No version at all: the 1.0 default.
		{"", 1, 0},
		{"no version here", 1, 0},
		{"Mailer binkp/1", 1, 0},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%q", c.ver), func(t *testing.T) {
			s := NewSession(nil, SessionConfig{})
			s.parseNUL("VER", c.ver)
			assert.Equal(t, c.major, s.remoteMajor, "major")
			assert.Equal(t, c.minor, s.remoteMinor, "minor")
		})
	}
}

// TestParseBinkpVersionKeepsEarlierOnMalformed: a later VER without a
// version does not undo the one an earlier VER gave. (A later VER with a
// version-shaped string and no protocol token, "TCMBinkP/0.71" alone,
// still reads by the old first-match rule, as it always did.)
func TestParseBinkpVersionKeepsEarlierOnMalformed(t *testing.T) {
	s := NewSession(nil, SessionConfig{})
	s.parseNUL("VER", "TCMBinkP/0.71 binkp/1.1")
	s.parseNUL("VER", "WinPoint")
	assert.True(t, s.SupportsBatchRestart())
	assert.Equal(t, 1, s.remoteMajor)
	assert.Equal(t, 1, s.remoteMinor)
}

// TestWinPointBannerGates: WinPoint's banner makes it a binkp/1.1 peer for
// batch restart; ND send mode still needs its OPT ND, which WinPoint does
// not send.
func TestWinPointBannerGates(t *testing.T) {
	s := NewSession(nil, SessionConfig{})
	s.parseNUL("VER", "TCMBinkP/0.71 binkp/1.1")
	assert.True(t, s.SupportsBatchRestart(), "batch restart")
	assert.False(t, s.ndSendActive(), "ND without OPT ND")
	s.parseNUL("OPT", "ND")
	assert.True(t, s.ndSendActive(), "ND with OPT ND")
}
