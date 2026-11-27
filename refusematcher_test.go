package binkp

import (
	"io"
	"path"
	"strings"
	"testing"
)

// testRefuseMatcher is the smallest RefuseMatcher the tests need: a
// case-insensitive glob and a line scan for a TIC's File / LFile fields.
// The session treats both as opaque caller knowledge.
func testRefuseMatcher() RefuseMatcher {
	return RefuseMatcher{
		Match: func(patterns []string, name string) (string, bool) {
			for _, p := range patterns {
				if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(name)); ok {
					return p, true
				}
			}
			return "", false
		},
		TICPayloadNames: func(r io.Reader) []string {
			body, _ := io.ReadAll(r)
			var names []string
			for _, line := range strings.FieldsFunc(string(body), func(r rune) bool { return r == '\r' || r == '\n' }) {
				key, val, _ := strings.Cut(strings.TrimSpace(line), " ")
				if k := strings.ToLower(key); (k == "file" || k == "lfile") && val != "" {
					names = append(names, strings.TrimSpace(val))
				}
			}
			return names
		},
	}
}

func TestSetRefuseFilesNeedsAMatcher(t *testing.T) {
	s := &Session{}
	assert.Panics(t, func() { s.SetRefuseFiles([]string{"*.zip"}, RefuseMatcher{}) })
	assert.NotPanics(t, func() { s.SetRefuseFiles(nil, RefuseMatcher{}) })
}

func TestIsTrivialSecret(t *testing.T) {
	for secret, want := range map[string]bool{
		"": true, "-": true, " ": true, " - ": true, "\t": true,
		"--": false, "x": false, "- -": false, "secret": false,
	} {
		assert.Equal(t, want, isTrivialSecret(secret), "%q", secret)
	}
}
