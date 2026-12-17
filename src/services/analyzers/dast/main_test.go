package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSerializeDASTEnforcesSingleActiveScan(t *testing.T) {
	sem := make(chan struct{}, 1)
	var active atomic.Int32
	var maxObserved atomic.Int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})

	handler := serializeDAST(sem, func(w http.ResponseWriter, _ *http.Request) {
		cur := active.Add(1)
		for {
			prev := maxObserved.Load()
			if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
				break
			}
		}
		select {
		case firstEntered <- struct{}{}:
			<-releaseFirst
		default:
		}
		active.Add(-1)
		w.WriteHeader(http.StatusOK)
	})

	done1 := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/analyze/dast", nil)
		rec := httptest.NewRecorder()
		handler(rec, req)
		done1 <- rec.Code
	}()

	<-firstEntered

	// Mentre la prima scansione occupa lo slot, una richiesta con contesto scaduto esce con 503 invece di collidere
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	reqTimeout := httptest.NewRequest(http.MethodPost, "/v1/analyze/dast", nil).WithContext(ctx)
	recTimeout := httptest.NewRecorder()
	handler(recTimeout, reqTimeout)
	if recTimeout.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when DAST slot is occupied past context deadline, got %d", recTimeout.Code)
	}

	close(releaseFirst)
	if code := <-done1; code != http.StatusOK {
		t.Fatalf("expected first request to finish 200, got %d", code)
	}
	if maxObserved.Load() != 1 {
		t.Fatalf("expected max concurrency 1 on dast-target, observed %d", maxObserved.Load())
	}
}
