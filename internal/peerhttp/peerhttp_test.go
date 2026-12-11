package peerhttp

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"slices"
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
