// Package peerhttp is the HTTP client for fetching the peer pingers'
// files (mlist2.txt, pubring.mix).
package peerhttp

import (
	"crypto/tls"
	"net/http"
	"time"
)

// curves makes the first ClientHello carry an X25519 key share.  By
// default Go 1.27.5 sends key shares for X25519MLKEM768 and P-384 only, and
// a peer that speaks only X25519 (echolot.virebent.art, 2026-12-11) then
// aborts the handshake with illegal_parameter instead of asking for an
// X25519 key share.  Without the P-256 and P-384 ML-KEM hybrids in the list
// Go sends X25519MLKEM768 and X25519.
var curves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}

// Client returns a client for the peers' files with the given timeout.
func Client(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{CurvePreferences: curves}
	return &http.Client{Timeout: timeout, Transport: tr}
}
