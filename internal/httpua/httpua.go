// Package httpua provides the single neutral User-Agent sent on every
// outbound HTTP request this program makes (FP-N-16).
//
// The value is a generic, widely deployed desktop-browser User-Agent
// shape. It carries no product, project or upstream name, so an egress
// peer or log sees only an ordinary browser client string instead of
// the Go default "Go-http-client/1.1".
package httpua

import "net/http"

// UserAgent is the neutral outbound User-Agent for all HTTP clients
// in this repository.
const UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// Apply sets the neutral User-Agent on req, replacing any existing one.
func Apply(req *http.Request) {
	if req != nil {
		req.Header.Set("User-Agent", UserAgent)
	}
}

// Header returns a header set carrying only the neutral User-Agent,
// for dialers (e.g. WebSocket) that take headers instead of a request.
func Header() http.Header {
	h := make(http.Header)
	h.Set("User-Agent", UserAgent)
	return h
}
