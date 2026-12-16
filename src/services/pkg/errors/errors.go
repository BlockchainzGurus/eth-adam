// Package errors writes masked JSON error responses so internal/DB details never leak (AC-EXT-LOGIN-02).
package errors

import (
	"encoding/json"
	"log"
	"net/http"
)

type publicError struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// WritePublic logs the full internal error server-side and returns a generic safe payload to the caller.
func WritePublic(w http.ResponseWriter, status int, code, publicMsg string, internalErr error) {
	if internalErr != nil {
		log.Printf("[internal-error] code=%s status=%d err=%v", code, status, internalErr)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(publicError{
		Error: publicMsg,
		Code:  code,
	})
}
