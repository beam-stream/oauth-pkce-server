package main

import (
	"net/http"
	"time"
)

const requestTimeout = 10 * time.Second

// newServer serves each request on its own goroutine. The whole request, headers and body, must arrive within
// requestTimeout.
func newServer(addr string, a *app) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           http.HandlerFunc(a.serveHTTP),
		ReadHeaderTimeout: requestTimeout,
		ReadTimeout:       requestTimeout,
		WriteTimeout:      2 * requestTimeout,
	}
}

func (a *app) serveHTTP(w http.ResponseWriter, r *http.Request) {
	out := answer{status: 500, html: "<p>Something went wrong.</p>"}
	func() {
		defer func() { _ = recover() }()
		sessionID := ""
		if c, err := r.Cookie(cookieName); err == nil {
			sessionID = c.Value
		}
		out = a.handle(r.Method, r.URL.Path, r.URL.Query(), sessionID)
	}()
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	if out.location != "" {
		h.Set("Location", out.location)
	}
	if out.cookie != "" {
		h.Set("Set-Cookie", out.cookie)
	}
	if out.html != "" {
		h.Set("Content-Type", "text/html; charset=utf-8")
	}
	w.WriteHeader(out.status)
	if out.html != "" {
		_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>BEAM sign-in</title>` + out.html))
	}
}
