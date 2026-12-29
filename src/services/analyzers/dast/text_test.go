package main

import "testing"

func TestCleanTextRemovesEveryBidiControl(t *testing.T) {
	if got := cleanText("a\u061cb\u200ec\u200fd\u202ee\x00", 100); got != "a b c d e " {
		t.Fatalf("%q", got)
	}
}
