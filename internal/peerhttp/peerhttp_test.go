package peerhttp

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// keyShares returns the groups of the key_share extension (51) of the
// first ClientHello read from c, or nil.
func keyShares(c net.Conn) []tls.CurveID {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 22 {
		return nil
	}
	b := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	if _, err := io.ReadFull(c, b); err != nil || len(b) < 4+2+32+1 {
		return nil
	}
	b = b[4+2+32:] // handshake header, version, random
	skip := func(n int) bool {
		if len(b) < n {
			return false
		}
		l := 0
		for _, x := range b[:n] {
			l = l<<8 | int(x)
		}
		if len(b) < n+l {
			return false
		}
		b = b[n+l:]
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) || len(b) < 2 { // session id, cipher suites, compression
		return nil
	}
	b = b[2:] // extensions length
	for len(b) >= 4 {
		typ, l := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return nil
		}
		ext := b[4 : 4+l]
		b = b[4+l:]
		if typ != 51 || len(ext) < 2 {
			continue
		}
		var gs []tls.CurveID
		for ext = ext[2:]; len(ext) >= 4; {
			g, kl := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
			gs = append(gs, tls.CurveID(g))
			if len(ext) < 4+kl {
				break
			}
			ext = ext[4+kl:]
		}
		return gs
	}
	return nil
}

// The first ClientHello carries an X25519 key share, so a peer that speaks
// only X25519 needn't ask for another one (see curves).
func TestX25519KeyShare(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []tls.CurveID, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		got <- keyShares(c)
	}()
	c := Client(5 * time.Second)
	if resp, err := c.Get("https://" + ln.Addr().String() + "/"); err == nil {
		resp.Body.Close()
	}
	if gs := <-got; !slices.Contains(gs, tls.X25519) {
		t.Errorf("key shares %v: no X25519", gs)
	}
}

func TestRedirects(t *testing.T) {
	var hit atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit.Store(true) }))
	defer other.Close()
	peer := http.NewServeMux()
	peer.Handle("/same", http.RedirectHandler("/ok", http.StatusFound))
	peer.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	peer.Handle("/other", http.RedirectHandler(other.URL, http.StatusFound))
	srv := httptest.NewServer(peer)
	defer srv.Close()
	c := Client(5 * time.Second)
	resp, err := c.Get(srv.URL + "/same")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != "ok" {
		t.Errorf("same host: %q", b)
	}
	if resp, err := c.Get(srv.URL + "/other"); err == nil || !strings.Contains(err.Error(), "another host") {
		if err == nil {
			resp.Body.Close()
		}
		t.Errorf("another host: %v", err)
	}
	if hit.Load() {
		t.Error("the other host was asked")
	}

	for _, tc := range []struct {
		from, to string
		ok       bool
	}{
		{"https://a.example/m", "https://a.example/n", true},
		{"http://a.example/m", "https://a.example/m", true},
		{"https://a.example/m", "https://A.example:443/m", true},
		{"http://a.example:80/m", "http://a.example/m", true},
		{"https://a.example/m", "http://a.example/m", false},
		{"https://a.example/m", "https://b.example/m", false},
		{"https://\u03c3.example/m", "https://\u03c2.example/m", false}, // sigmas: two names in the DNS
		{"http://a.example/m", "http://a.example:8080/m", false},
		{"http://a.example/m", "http://127.0.0.1/", false},
	} {
		from, _ := http.NewRequest("GET", tc.from, nil)
		to, _ := http.NewRequest("GET", tc.to, nil)
		if err := checkRedirect(to, []*http.Request{from}); (err == nil) != tc.ok {
			t.Errorf("%s -> %s: %v", tc.from, tc.to, err)
		}
	}
}
