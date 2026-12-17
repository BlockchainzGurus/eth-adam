package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSandboxSlotMutualExclusion(t *testing.T) {
	slot := &sandboxSlot{}
	mux := newSandboxMux(slot)

	// Job 1 acquisisce lo slot della sandbox (attualmente ritorna 501 stub mantenendo il lock finche' non viene chiamato stop)
	req1 := httptest.NewRequest(http.MethodPost, "/v1/sandbox/start", bytes.NewBufferString(`{"jobId":"job-1","snapshotPath":"/work/shared-snapshots/job-1"}`))
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 for stubbed job-1 start, got %d", rec1.Code)
	}

	// Job 2 concorrente viene respinto con 409 SANDBOX_BUSY
	req2 := httptest.NewRequest(http.MethodPost, "/v1/sandbox/start", bytes.NewBufferString(`{"jobId":"job-2","snapshotPath":"/work/shared-snapshots/job-2"}`))
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when sandbox is busy, got %d", rec2.Code)
	}

	// Job 2 non puo' fermare la sandbox di Job 1
	stopWrong := httptest.NewRequest(http.MethodPost, "/v1/sandbox/stop", bytes.NewBufferString(`{"jobId":"job-2"}`))
	recStopWrong := httptest.NewRecorder()
	mux.ServeHTTP(recStopWrong, stopWrong)
	if recStopWrong.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when wrong job stops sandbox, got %d", recStopWrong.Code)
	}

	// Job 1 rilascia la sandbox; ora Job 2 puo' acquisirla
	stopOk := httptest.NewRequest(http.MethodPost, "/v1/sandbox/stop", bytes.NewBufferString(`{"jobId":"job-1"}`))
	recStopOk := httptest.NewRecorder()
	mux.ServeHTTP(recStopOk, stopOk)
	if recStopOk.Code == http.StatusConflict {
		t.Fatalf("expected job-1 stop to release lock, got 409")
	}

	req2Retry := httptest.NewRequest(http.MethodPost, "/v1/sandbox/start", bytes.NewBufferString(`{"jobId":"job-2","snapshotPath":"/work/shared-snapshots/job-2"}`))
	rec2Retry := httptest.NewRecorder()
	mux.ServeHTTP(rec2Retry, req2Retry)
	if rec2Retry.Code == http.StatusConflict {
		t.Fatalf("expected job-2 to acquire sandbox after release, got 409")
	}
}
