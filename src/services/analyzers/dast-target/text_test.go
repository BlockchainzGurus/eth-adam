package main

import (
	"strings"
	"testing"
)

func TestCleanReasons(t *testing.T) {
	for in, want := range map[string]string{
		"a\u061cb\u200ec\u200fd\u202ee\x00f": "a b c d e f",
		"a\ufffdb\xffc":                      "a b c",
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := clean(strings.Repeat("è", maxReasonRunes+1)); got != strings.Repeat("è", maxReasonRunes) {
		t.Errorf("limit: %d bytes", len(got))
	}
}
