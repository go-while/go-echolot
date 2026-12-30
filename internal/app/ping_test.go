package app

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-while/go-echolot/internal/keys"
	"github.com/go-while/go-echolot/internal/mailout"
	"github.com/go-while/go-echolot/internal/pinger"
	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/store"
	"github.com/go-while/go-echolot/internal/token"
)

// plainEncoder stands in for yamn: it "encrypts" by returning the mail as
// it is, addressed to the first hop.
type plainEncoder struct{ fail error }

func (e plainEncoder) Encode(_ context.Context, chain []pinger.Hop, mail []byte) (string, []byte, error) {
	if e.fail != nil {
		return "", nil, e.fail
	}
	return chain[0].Address, mail, nil
}

// pingHarness has victor with its real key, proven and published, and a
// forged key for it, quarantined.
func pingHarness(t *testing.T) (*harness, string, string) {
	h := newHarness(t, true)
	h.d.encoder = plainEncoder{}
	h.command("add", "yamn@virebent.art", "victor")
	real := replies.ParseKey([]byte(liveKey(t, "victor"))).Keys[0]
	forged := replies.ParseKey([]byte(liveKey(t, "yamn4"))).Keys[0]
	h.st.Update(func(st *store.State) error {
		r := st.Remailers["yamn@virebent.art"]
		r.Keys = map[string]*store.Key{}
		for _, k := range []struct {
			pk    replies.ParsedKey
			state string
		}{{real, store.KeyStateActive}, {forged, store.KeyStateQuarantined}} {
			r.Keys[k.pk.KeyID] = &store.Key{KeyID: k.pk.KeyID, Nick: "victor", Address: r.Address, Version: k.pk.Version,
				Caps: k.pk.Caps, Created: k.pk.Created, Expires: k.pk.Expires, PK: store.PublicKey(k.pk.PK),
				LastSeen: h.clock.Now(), State: k.state}
		}
		keys.SetProven(r.Keys[real.KeyID], h.clock.Now().Add(-time.Hour))
		return nil
	})
	return h, real.KeyID, forged.KeyID
}

// TestPingCounted: a ping counts only if its key was published when it
// was sent, decided then: deleting the forged key later doesn't turn its
// lost pings into losses of victor (review of #8).
func TestPingCounted(t *testing.T) {
	h, real, forged := pingHarness(t)
	h.command("sendpings")
	out, _ := h.st.Pings("yamn@virebent.art", time.Time{})
	if len(out) != 2 {
		t.Fatalf("pings: %+v\n%s", out, h.log)
	}
	for _, p := range out {
		if want := p.KeyID == real; p.Counted != want {
			t.Errorf("ping to %s: counted %v", p.KeyID, p.Counted)
		}
	}
	h.st.Update(func(st *store.State) error { delete(st.Remailers["yamn@virebent.art"].Keys, forged); return nil })
	var ks map[string]*store.Key
	h.st.View(func(st *store.State) { ks = st.Remailers["yamn@virebent.art"].Keys })
	counted := h.d.countedPing(ks, h.clock.Now())
	for _, p := range out {
		if counted(p) != (p.KeyID == real) {
			t.Errorf("after deleting the forged key, ping to %s counted %v", p.KeyID, counted(p))
		}
	}
	h.d.cfg.Compat.DropPingsWithKey = true
	for _, day := range []time.Duration{5, 6} { // Echolot would have deleted the key
		at := h.clock.Now().Add(day * 24 * time.Hour)
		for _, p := range out {
			if got := h.d.countedPing(ks, at)(p); got != (p.KeyID == real && day == 5) {
				t.Errorf("drop_pings_with_key, after %d days: ping to %s counted %v", day, p.KeyID, got)
			}
		}
	}
}

// TestPingCountedOldKey: once the next key is chosen for publishing, pings
// to the old one don't count: the remailer may have deleted it.
func TestPingCountedOldKey(t *testing.T) {
	h, _, next := pingHarness(t)
	h.st.Update(func(st *store.State) error {
		k := st.Remailers["yamn@virebent.art"].Keys[next]
		k.State, k.LastSeen = store.KeyStateActive, h.clock.Now().Add(time.Minute)
		keys.SetProven(k, h.clock.Now())
		return nil
	})
	h.command("sendpings")
	out, _ := h.st.Pings("yamn@virebent.art", time.Time{})
	if len(out) != 2 {
		t.Fatalf("pings: %+v\n%s", out, h.log)
	}
	for _, p := range out {
		if p.Counted != (p.KeyID == next) {
			t.Errorf("ping to %s: counted %v, want only those to %s", p.KeyID, p.Counted, next)
		}
	}
}

// TestAnswerRebuilds: a key that answers again after a long silence gets into
// the keyring with the next debounced build, not only with the hourly one.
func TestAnswerRebuilds(t *testing.T) {
	h, real, _ := pingHarness(t)
	h.st.Update(func(st *store.State) error {
		st.Remailers["yamn@virebent.art"].Keys[real].AnsweredAt = h.clock.Now().Add(-6 * 24 * time.Hour)
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	builds := 0
	h.d.loop.Debounced(jobPubring, 0, func(context.Context, time.Time) { builds++ })
	h.d.loop.Every("end", time.Minute, func(context.Context, time.Time) { cancel() })
	h.receive(h.ping("yamn@virebent.art", real))
	h.clock.Advance(time.Minute)
	if err := h.d.loop.Run(ctx); err != nil || builds != 1 {
		t.Errorf("%d builds, %v\n%s", builds, err, h.log)
	}
}

// TestAliveByPing: a remailer that answers pings stays active and keeps its
// conf when none of its other replies arrive.
func TestAliveByPing(t *testing.T) {
	h, real, _ := healthHarness(t)
	const addr = "yamn@virebent.art"
	h.st.Update(func(st *store.State) error {
		st.Remailers[addr].Status, st.Remailers[addr].TTL = store.StatusTTLTimeout, 0
		return nil
	})
	h.clock.Advance(6 * 24 * time.Hour)
	mail := h.ping(addr, real)
	h.receive(mail)
	h.d.Daily(h.clock.Now())
	h.st.View(func(st *store.State) {
		if r := st.Remailers[addr]; r.Status != store.StatusActive || r.TTL != store.DefaultTTL || r.Conf == nil {
			t.Errorf("%+v", r)
		}
	})
	h.st.Update(func(st *store.State) error { st.Remailers[addr].TTL = 1; return nil })
	h.receive(mail) // the same one again
	h.st.View(func(st *store.State) {
		if r := st.Remailers[addr]; r.TTL != 1 {
			t.Errorf("a ping that came back again restores the TTL: %d", r.TTL)
		}
	})
	h.clock.Advance(6 * 24 * time.Hour) // silent now
	h.d.Daily(h.clock.Now())
	h.st.View(func(st *store.State) {
		if c := st.Remailers[addr].Conf; c != nil {
			t.Errorf("%+v", c)
		}
	})
}

// TestManualUnknownAddress: getkeyconf and sendpings for an address that
// sends nothing say so; the domain may be in any case.
func TestManualUnknownAddress(t *testing.T) {
	h, _, _ := pingHarness(t)
	for _, c := range []struct{ verb, addr, want string }{
		{"getkeyconf", "nobody@example.org", "error: 1 failed (see the log); not all requests sent"},
		{"getkeyconf", "yamn@VIREBENT.art", "requests sent"},
		{"sendpings", "nobody@example.org", "error: 1 failed (see the log); not all pings sent"},
		{"sendpings", "yamn@VIREBENT.art", "pings sent"},
	} {
		if got := h.command(c.verb, c.addr); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s %s said %q, want %q", c.verb, c.addr, got, c.want)
		}
	}
	h.command("set", "pingit=off", "yamn@virebent.art")
	if got := h.command("sendpings", "yamn@virebent.art"); len(got) != 1 || !strings.HasPrefix(got[0], "error: 1 failed") {
		t.Errorf("sendpings with pingit off said %q", got)
	}
}

// TestPingSendFailure: any send error is ours, an abort, even a 5xx.
func TestPingSendFailure(t *testing.T) {
	h, _, _ := pingHarness(t)
	h.mailer.fail = fmt.Errorf("550 relaying denied: %w", mailout.ErrPermanent)
	// The operator is told (GE-13c): both keys of victor are pingable.
	if got := h.command("sendpings"); len(got) != 1 || got[0] != "error: 2 failed (see the log); not all pings sent" {
		t.Errorf("sendpings said %q", got)
	}
	out, _ := h.st.Pings("yamn@virebent.art", time.Time{})
	if len(out) != 0 {
		t.Errorf("pings still out (counted as lost): %+v", out)
	}
	h.d.encoder = plainEncoder{fail: fmt.Errorf("yamn: exit status 1: %w", pinger.ErrLocal)}
	h.mailer.fail = nil
	h.command("sendpings")
	if out, _ := h.st.Pings("yamn@virebent.art", time.Time{}); len(out) != 0 {
		t.Errorf("pings out after a yamn failure: %+v", out)
	}
}

// TestProofAfterCrash: the done was saved but the proof wasn't (a crash
// between the two); the same mail again proves the key.
func TestProofAfterCrash(t *testing.T) {
	h, _, forged := pingHarness(t)
	sent := h.clock.Now()
	p, _ := h.st.AddPing(store.Ping{Addr: "yamn@virebent.art", KeyID: forged, Sent: sent})
	sealed, err := pinger.Seal(&h.d.macKey, &h.d.boxKey, pinger.Body{Remailer: p.Addr, Type: pinger.TypeMix,
		KeyID: forged, Sent: p.Sent, ID: p.ID}, 64, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	to, _ := h.d.minter.Address(token.Token{Kind: token.KindPing, Time: p.Sent})
	h.clock.Advance(time.Minute)
	h.st.PingDone(p.ID, h.clock.Now(), 60) // saved before the "crash"
	h.deliver(string(pinger.Mail(to, "", false, sealed)))
	h.d.ScanMail(context.Background())
	h.st.View(func(st *store.State) {
		if k := st.Remailers["yamn@virebent.art"].Keys[forged]; k.ProvenAt.IsZero() {
			t.Errorf("key not proven after the mail came again\n%s", h.log)
		}
	})
}

// ping returns a ping to a key of addr, sent now, as it comes back.
func (h *harness) ping(addr, keyid string) string {
	p, _ := h.st.AddPing(store.Ping{Addr: addr, KeyID: keyid, Sent: h.clock.Now()})
	sealed, err := pinger.Seal(&h.d.macKey, &h.d.boxKey, pinger.Body{Remailer: addr, Type: pinger.TypeMix,
		KeyID: keyid, Sent: p.Sent, ID: p.ID}, 64, rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	to, _ := h.d.minter.Address(token.Token{Kind: token.KindPing, Time: p.Sent})
	return string(pinger.Mail(to, "", false, sealed))
}

// receive handles mail a minute from now.
func (h *harness) receive(mail string) {
	h.clock.Advance(time.Minute)
	h.deliver(mail)
	h.d.ScanMail(context.Background())
}

// TestSilentKeyNotPublished: the remailer's newest key isn't published any
// more a day after the last ping that it answered, if an older one does.
func TestSilentKeyNotPublished(t *testing.T) {
	const addr = "yamn@virebent.art"
	h, old, next := pingHarness(t)
	h.st.Update(func(st *store.State) error {
		k := st.Remailers[addr].Keys[next]
		k.State, k.FirstSeen = store.KeyStateActive, h.clock.Now()
		return nil
	})
	check := func(when, want string) {
		t.Helper()
		h.st.View(func(st *store.State) {
			if k := keys.Publishable(st.Remailers[addr], h.clock.Now(), true); k == nil || k.KeyID != want {
				t.Errorf("%s: published %+v, want %s\n%s", when, k, want, h.log)
			}
		})
	}
	last := h.ping(addr, next)
	h.receive(h.ping(addr, next))
	check("the newest one answers", next)
	h.clock.Advance(24*time.Hour - time.Minute)
	h.receive(h.ping(addr, old))
	check("a day later only the old one", old)
	h.receive(last) // it was a day on its way
	check("a late answer", old)
	h.receive(h.ping(addr, next))
	check("it answers again", next)
}

// TestSilentKey: whoever saw a request can list a key that the remailer has
// lost, but not answer a ping to it.  So that doesn't hold back the new key
// once this is proven.  An old key that still answers does.
func TestSilentKey(t *testing.T) {
	const addr = "yamn@virebent.art"
	for name, answers := range map[string]bool{"lost": false, "still there": true} {
		t.Run(name, func(t *testing.T) {
			h, old, next := pingHarness(t)
			h.st.Update(func(st *store.State) error {
				k := st.Remailers[addr].Keys[next]
				k.Sightings, k.LastSeen = 2, h.clock.Now().Add(time.Minute)
				st.Pending = []store.PendingChange{{Address: addr, Kind: store.PendingKeyChange, Old: old, New: next, Since: h.clock.Now()}}
				return nil
			})
			h.receive(h.ping(addr, old))
			h.receive(h.ping(addr, next))
			h.clock.Advance(23 * time.Hour)
			if answers {
				h.receive(h.ping(addr, old))
			}
			to, _ := h.d.minter.Address(token.Token{Kind: token.KindKey, ID: 1, Time: h.clock.Now()})
			h.receive("To: " + to + "\n\n" + liveKey(t, "victor")) // lists the old key
			h.clock.Advance(time.Hour)
			h.d.BuildKeys(h.clock.Now())
			h.st.View(func(st *store.State) {
				if k := st.Remailers[addr].Keys[next]; (k.State == store.KeyStateQuarantined) != answers {
					t.Errorf("the new key is %s\n%s", k.State, h.log)
				}
			})
		})
	}
}

// TestFromlines: a ping that comes back records the exit's From header
// and whether it added text above or below (E:Pinger.pm:150-205).
func TestFromlines(t *testing.T) {
	h, real, _ := pingHarness(t)
	for i, tc := range []struct {
		withFrom   bool
		from, pre  string
		post       string
		top, bot   bool
		wantFrom   string
		wantStored bool
	}{
		{false, "Nobody <nobody@exit.example>", "", "", false, false, "Nobody <nobody@exit.example>", true},
		{true, "pinger@pinger.example.org", "This mail was sent anonymously.\n\n", "\n-- \nAbuse: abuse@exit.example\n", true, true, "pinger@pinger.example.org", true},
	} {
		sent := h.clock.Now().Add(time.Duration(i) * time.Second)
		p, _ := h.st.AddPing(store.Ping{Addr: "yamn@virebent.art", KeyID: real, WithFrom: tc.withFrom, Sent: sent})
		sealed, _ := pinger.Seal(&h.d.macKey, &h.d.boxKey, pinger.Body{Remailer: p.Addr, Type: pinger.TypeMix,
			KeyID: real, WithFrom: tc.withFrom, Sent: p.Sent, ID: p.ID}, 64, rand.Reader)
		to, _ := h.d.minter.Address(token.Token{Kind: token.KindPing, Time: p.Sent})
		h.clock.Advance(time.Minute)
		h.deliver(fmt.Sprintf("From: %s\nTo: %s\n\n%s%s%s", tc.from, to, tc.pre, sealed, tc.post))
		h.d.ScanMail(context.Background())
		h.st.View(func(st *store.State) {
			wf := 0
			if tc.withFrom {
				wf = 1
			}
			f, ok := st.Fromlines["yamn@virebent.art"][wf]
			if !ok || f.From != tc.wantFrom || f.DisclaimTop != tc.top || f.DisclaimBot != tc.bot {
				t.Errorf("case %d: %+v %v\n%s", i, f, ok, h.log)
			}
		})
	}
	// Expired after 5 days.
	h.st.Update(func(st *store.State) error { expireFromlines(st, h.clock.Now().Add(6*24*time.Hour)); return nil })
	h.st.View(func(st *store.State) {
		if len(st.Fromlines) != 0 {
			t.Errorf("not expired: %+v", st.Fromlines)
		}
	})
	if got := cleanFrom("a\x00bé" + strings.Repeat("x", 300)); strings.ContainsAny(got, "\x00é") || len(got) > maxFromLen+3 {
		t.Errorf("cleanFrom: %q", got)
	}
}

// TestBrokenChains: chain pings that don't come back make a broken chain
// in mlist2.txt; the sections are always printed with chain pings on.
func TestBrokenChains(t *testing.T) {
	h := newHarness(t, false)
	h.d.encoder = plainEncoder{}
	// victor is added with its domain in upper case: its key says
	// yamn@virebent.art (same address, §6.4), the chain pings and their
	// evaluation must still match (review of phase 3).
	stored := map[string]string{"victor": "yamn@VIREBENT.art", "yamn4": "yamn4@mixmin.net"}
	for _, nick := range []string{"victor", "yamn4"} {
		k := replies.ParseKey([]byte(liveKey(t, nick))).Keys[0]
		h.command("add", stored[nick], nick)
		h.st.Update(func(st *store.State) error {
			r := st.Remailers[stored[nick]]
			r.ShowIt = true
			r.Conf = &store.Conf{Nick: nick, Caps: fmt.Sprintf(`$remailer{"%s"} = "<%s> v2";`, nick, k.Address)}
			r.Keys = map[string]*store.Key{k.KeyID: {KeyID: k.KeyID, Nick: nick, Address: k.Address, Version: k.Version,
				Caps: k.Caps, Created: k.Created, Expires: k.Expires, PK: store.PublicKey(k.PK), LastSeen: h.clock.Now(),
				State: store.KeyStateActive}}
			return nil
		})
	}
	h.clock.Advance(12 * time.Hour) // keys of 2026-10-17..31 valid; e2eStart is 10-22 00:00
	// The operator may type a domain in another case than stored (YG-02).
	for i := range 3 {
		pair := []string{"yamn@VIREBENT.art:yamn4@mixmin.net", "yamn@virebent.art:yamn4@MIXMIN.net"}[i%2]
		if got := h.command("sendchainpings", pair); len(got) != 1 || got[0] != "chain pings sent" {
			t.Errorf("sendchainpings %s said %q", pair, got)
		}
		h.clock.Advance(24 * time.Hour)
	}
	if got := len(h.st.ChainPings(time.Time{})); got != 3 {
		t.Fatalf("%d chain pings journalled\n%s", got, h.log)
	}
	if n := len(h.mailer.take()); n != 3 {
		t.Errorf("%d chain pings sent", n)
	}
	h.command("buildstats")
	ml, _ := os.ReadFile(filepath.Join(h.cfg.Paths.PrivateResultsDir, "mlist2.txt"))
	if !strings.Contains(string(ml), "Broken type-I remailer chains:\n") || !strings.Contains(string(ml), "Broken type-II remailer chains:\n(") {
		t.Errorf("mlist2.txt:\n%s", ml)
	}
	html, _ := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, "mlist2.html"))
	if !strings.Contains(string(html), "victor") {
		t.Errorf("mlist2.html lacks the chain")
	}

	// The mail fuse stops the loop: one try, not every pair.
	h.mailer.fail = fmt.Errorf("fuse: %w", mailout.ErrRateLimited)
	before := len(h.st.ChainPings(time.Time{}))
	if got := h.command("sendchainpings", "all"); len(got) != 1 || !strings.HasPrefix(got[0], "error: 2 failed") {
		t.Errorf("sendchainpings all at the fuse said %q", got)
	}
	if !strings.Contains(h.log.String(), "mail.max_per_hour reached: chain pings left") || len(h.st.ChainPings(time.Time{})) != before {
		t.Errorf("rate limit: %d chain pings\n%s", len(h.st.ChainPings(time.Time{})), h.log)
	}

	// The first hop sees the address of the second: hidden ones only by name.
	h.mailer.fail = nil
	broken := func() bool {
		h.command("buildstats")
		b, _ := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, "mlist2.txt"))
		return strings.Contains(string(b), "\n(")
	}
	public := broken()
	setCaps := func(old, new string) {
		h.st.Update(func(st *store.State) error {
			c := st.Remailers["yamn4@mixmin.net"].Conf
			c.Caps = strings.Replace(c.Caps, old, new, 1)
			return nil
		})
	}
	setCaps(" v2", " testing v2")
	test := broken()
	setCaps(" testing v2", " v2")
	again := broken()
	h.command("set", "showit=off", "yamn4@mixmin.net")
	if hidden := broken(); !public || test || !again || hidden {
		t.Errorf("the broken chain is public: %v, one is testing: %v, not any more: %v, hidden: %v", public, test, again, hidden)
	}
	h.command("sendchainpings", "all")
	for at := h.clock.Now(); at.Before(h.clock.Now().Add(8 * 24 * time.Hour)); at = at.Add(h.cfg.Schedule.Tick) {
		h.d.ChainPings(context.Background(), at, nil, false)
	}
	if n := len(h.mailer.take()); n != 0 {
		t.Errorf("%d chain pings with a hidden remailer", n)
	}
	h.command("sendchainpings", "yamn@virebent.art:yamn4@mixmin.net")
	if n := len(h.mailer.take()); n != 1 {
		t.Errorf("%d chain pings, want the one named", n)
	}
}
