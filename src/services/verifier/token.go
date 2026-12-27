package main

import (
	"errors"
	"regexp"
)

var (
	errUnsafeToken = errors.New("invalid GitHub token format")
	tokenRe        = regexp.MustCompile(`^"[A-Za-z0-9_.-]{0,256}"$`)
)

// secret holds a GitHub PAT, in memory only. It never prints or serialises its value. After json.Unmarshal it
// owns a private copy: wipe it when it is no longer needed.
// Known limit: net/http needs the Authorization header as a string, and that copy cannot be wiped.
type secret struct{ value []byte }

// UnmarshalJSON accepts only the characters of GitHub tokens, so no escape sequence has to be decoded.
func (s *secret) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	if !tokenRe.Match(data) {
		return errUnsafeToken
	}
	s.value = append([]byte(nil), data[1:len(data)-1]...)
	return nil
}

// MarshalJSON, String and GoString keep the token out of payloads and logs.
func (s secret) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }
func (s secret) String() string               { return "[redacted]" }

// GoString implements fmt.GoStringer.
func (s secret) GoString() string { return "[redacted]" }

func (s *secret) wipe() {
	clear(s.value)
	s.value = nil
}
