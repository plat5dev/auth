package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"
)

// NewInternalHandler builds the internal HTTP handler for /health/live, /health/ready, and /metrics.
// /health/live reports process liveness only (returns 200 while serving, independent of DB and drain state).
// /health/ready reports readiness (verifies DB connectivity and flips to 503 immediately while draining).
// Health responses match Plat5's standard {"status":"healthy"|"unhealthy"} contract.
func NewInternalHandler(checkReady func(context.Context) error, draining *atomic.Bool, metricsHandler http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health/live", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
		}
	})
	mux.HandleFunc("/health/ready", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")

		checks := map[string]string{
			"database": "ok",
			"draining": "ok",
		}
		healthy := true
		if draining != nil && draining.Load() {
			checks["draining"] = "shutting_down"
			healthy = false
		}
		if checkReady != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			if err := checkReady(ctx); err != nil {
				checks["database"] = "unavailable"
				healthy = false
			}
		}

		status := "healthy"
		code := http.StatusOK
		if !healthy {
			status = "unhealthy"
			code = http.StatusServiceUnavailable
		}
		w.WriteHeader(code)
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": status,
				"checks": checks,
			})
		}
	})
	if metricsHandler != nil {
		mux.Handle("/metrics", metricsHandler)
	}
	return mux
}
