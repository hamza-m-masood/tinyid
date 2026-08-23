package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestHealthz exercises the route through the real mux without binding a port.
// This is the payoff of newMux returning its own ServeMux: with
// http.DefaultServeMux there is one global instance, so a test cannot build a
// router in isolation.
func TestHealthz(t *testing.T) {
	mux := newMux(nil)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if got, want := rec.Code, http.StatusOK; got != want {
		t.Errorf("status = %d, want %d", got, want)
	}
	if rec.Body.Len() == 0 {
		t.Error("body is empty, want a non-empty response")
	}
}

// An unregistered path must 404 rather than fall through to a catch-all.
func TestUnknownRoute(t *testing.T) {
	mux := newMux(nil)

	req := httptest.NewRequest(http.MethodGet, "/nope", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if got, want := rec.Code, http.StatusNotFound; got != want {
		t.Errorf("status = %d, want %d", got, want)
	}
}
