// Package peerhttp is the HTTP client for fetching the peer pingers'
// files (mlist2.txt, pubring.mix).
package peerhttp

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"strings"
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
	tr.MaxResponseHeaderBytes = 64 << 10 // Go's default is 10 MiB, and errors quote its text
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: checkRedirect}
}

// checkRedirect follows a redirect only on the same host and port, or from
// http to https on the same host: a peer mustn't make us fetch from
// another host, such as one only this machine can reach, or without TLS
// what we asked for with it.
func checkRedirect(req *http.Request, via []*http.Request) error {
	from, to := via[len(via)-1].URL, req.URL
	upgrade := from.Scheme == "http" && to.Scheme == "https"
	switch {
	case len(via) >= 10:
		return errors.New("stopped after 10 redirects")
	case from.Scheme != to.Scheme && !upgrade:
		return errors.New("redirect from https to http refused")
	case strings.ToLower(from.Hostname()) != strings.ToLower(to.Hostname()) || port(from) != port(to) && !upgrade:
		return errors.New("redirect to another host or port refused")
	}
	return nil
}

// port returns the port of an http or https URL.
func port(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case u.Scheme == "https":
		return "443"
	}
	return "80"
}
