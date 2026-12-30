package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-while/go-echolot/internal/config"
	"github.com/go-while/go-echolot/internal/health"
	"github.com/go-while/go-echolot/internal/keys"
	"github.com/go-while/go-echolot/internal/mailout"
	"github.com/go-while/go-echolot/internal/output"
	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/store"
	"github.com/go-while/go-echolot/internal/token"
)

// healthHarness is pingHarness with victor's conf, so its key is in the
// public keyring.
func healthHarness(t *testing.T) (*harness, string, string) {
	h, real, forged := pingHarness(t)
	h.st.Update(func(st *store.State) error {
		r := st.Remailers["yamn@virebent.art"]
		r.Conf = &store.Conf{Nick: "victor", Caps: `$remailer{"victor"} = "<yamn@virebent.art> v2";`, LastUpdate: h.clock.Now()}
		return nil
	})
	return h, real, forged
}

// checks runs the health checks now, by name.
func (h *harness) checks() map[string]health.Check {
	h.t.Helper()
	m := map[string]health.Check{}
	for _, c := range h.d.HealthChecks(h.clock.Now()) {
		m[c.Name] = c
	}
	return m
}

func (h *harness) wantCheck(name string, l health.Level, detail string) {
	h.t.Helper()
	c, ok := h.checks()[name]
	if !ok || c.State != l || !strings.Contains(c.Detail, detail) {
		h.t.Errorf("%s: %s %q, want %s with %q", name, c.State, c.Detail, l, detail)
	}
}

func TestHealthStatusFiles(t *testing.T) {
	h, _, _ := healthHarness(t)
	ctx := context.Background()
	h.d.ScanMail(ctx)
	h.d.BuildStats(h.clock.Now())
	r := h.d.Health(ctx, h.clock.Now())
	got := map[string]health.Check{}
	for _, c := range r.Checks {
		got[c.Name] = c
	}
	for _, name := range []string{"mailbox_scan", "ping_replies", "send_failures", "mlist2_age", "keys", "yamn_selftest", "journals", "pending", "bounces", "disk_state", "disk_results"} {
		if _, ok := got[name]; !ok {
			t.Errorf("no check %s", name)
		}
	}
	if _, ok := got["key_agreement"]; ok {
		t.Error("peer_keys without peers")
	}
	if c := got["keys"]; c.State != health.OK || c.Detail != "1 keys published" {
		t.Errorf("keys: %+v", c)
	}
	data, err := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, StatusJSON))
	if err != nil {
		t.Fatal(err)
	}
	back, err := health.ParseReport(data)
	if err != nil || !back.Generated.Equal(h.clock.Now()) || back.Pinger != "Test pinger" || len(back.Checks) != len(r.Checks) {
		t.Errorf("status.json: %+v, %v", back, err)
	}
	txt, _ := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, StatusText))
	if !strings.Contains(string(txt), "ok    mailbox_scan       last good scan 0s ago\n") {
		t.Errorf("status.txt:\n%s", txt)
	}

	// No scan and no stats for 40 minutes.
	h.clock.Advance(40 * time.Minute)
	h.wantCheck("mailbox_scan", health.Crit, "last good scan 40m ago")
	h.wantCheck("mlist2_age", health.Warn, "generated 40m ago")
	h.d.ScanMail(ctx)
	h.wantCheck("mailbox_scan", health.OK, "0s ago")

	// The self-test.
	h.d.SelfTest(ctx, h.clock.Now())
	h.wantCheck("yamn_selftest", health.OK, "passed")
	h.d.encoder = plainEncoder{fail: errors.New("yamn is gone")}
	h.d.SelfTest(ctx, h.clock.Now())
	h.wantCheck("yamn_selftest", health.Crit, "no pings can be sent")
	if !strings.Contains(h.log.String(), "yamn is gone") {
		t.Error("the self-test error isn't logged")
	}
}

func TestHealthKeys(t *testing.T) {
	h, real, forged := healthHarness(t)
	var exp time.Time
	h.st.View(func(st *store.State) { exp = st.Remailers["yamn@virebent.art"].Keys[real].Expires.End() })
	// A key change waits in quarantine.
	h.st.Update(func(st *store.State) error {
		st.Pending = []store.PendingChange{{Address: "yamn@virebent.art", Kind: store.PendingKeyChange, New: forged}}
		return nil
	})
	h.wantCheck("pending", health.Warn, "yamn@virebent.art: key "+forged)
	// 12 hours before the published key expires; the forged key expires
	// earlier, so it's no successor.
	h.clock.Jump(exp.Add(-12 * time.Hour).Sub(h.clock.Now()))
	h.st.Update(func(st *store.State) error {
		st.Remailers["yamn@virebent.art"].Keys[forged].Expires = st.Remailers["yamn@virebent.art"].Keys[real].Expires.AddDays(-1)
		st.Remailers["yamn@virebent.art"].Keys[real].AnsweredAt = h.clock.Now()
		return nil
	})
	h.wantCheck("keys", health.Warn, "victor (expires ")
	h.st.Update(func(st *store.State) error {
		st.Remailers["yamn@virebent.art"].Keys[forged].Expires = st.Remailers["yamn@virebent.art"].Keys[real].Expires.AddDays(10)
		return nil
	})
	h.wantCheck("keys", health.OK, "1 keys published")
	h.st.Update(func(st *store.State) error { st.Remailers["yamn@virebent.art"].ShowIt = false; return nil })
	h.wantCheck("keys", health.Crit, "no keys published")
}

func TestHealthReplies(t *testing.T) {
	h, _, _ := healthHarness(t)
	h.wantCheck("ping_replies", health.OK, "no ping waiting")
	h.command("sendpings")
	h.clock.Advance(2 * time.Hour)
	h.wantCheck("ping_replies", health.OK, "last reply never")
	h.clock.Advance(2 * time.Hour)
	h.wantCheck("ping_replies", health.Warn, "no ping reply for 4h")
	h.clock.Advance(4 * time.Hour)
	// One remailer pingable: warn, not crit.
	h.wantCheck("ping_replies", health.Warn, "no ping reply for 8h (last reply never; 1 remailers pingable)")
	// After a restart, the pings sent before it count from the start.
	h.restart()
	h.wantCheck("ping_replies", health.OK, "")
}

func TestHealthSendFailures(t *testing.T) {
	h, _, _ := healthHarness(t)
	h.command("sendpings") // two keys: two sends
	h.wantCheck("send_failures", health.OK, "0 of 2 sends failed")
	h.mailer.fail = fmt.Errorf("421 try later: %w", mailout.ErrTemporary)
	h.command("sendpings")
	h.wantCheck("send_failures", health.Warn, "2 of 4 sends failed")
	// The rate fuse sends nothing: it isn't a failure, but shows.
	h.mailer.fail = &mailout.Error{Op: "rate fuse", Err: mailout.ErrRateLimited}
	h.command("sendpings")
	h.wantCheck("send_failures", health.Warn, "2 of 4 sends failed in the last hour; mail.max_per_hour held back 1 mails")
	h.clock.Advance(time.Hour + time.Second)
	h.mailer.fail = errors.New("sendmail: exit status 75")
	h.command("sendpings")
	h.command("sendpings")
	h.wantCheck("send_failures", health.Crit, "all 4 sends failed")
}

// TestHealthHungSends: with a sendmail command that hangs, the first send of
// every tick lasts until the tick is over.  That is a failure; a send that
// began just before the end isn't.
func TestHealthHungSends(t *testing.T) {
	h, _, _ := healthHarness(t)
	h.d.tickBudget = 10 * time.Millisecond
	h.mailer.block = true
	for range 3 {
		h.command("sendpings")
	}
	h.wantCheck("send_failures", health.OK, "0 of 0 sends failed")
	h.mailer.stop = func() { h.clock.Advance(5 * time.Minute) }
	for range 3 {
		h.command("sendpings")
	}
	h.wantCheck("send_failures", health.Crit, "all 3 sends failed")
}

// TestHealthMailLeft: more mail than a scan handles for some minutes shows.
func TestHealthMailLeft(t *testing.T) {
	h, _, _ := healthHarness(t)
	h.d.scanner.MaxTime = 1 // one mail per scan
	for range 4 {
		h.deliver("From: spam@example.com\nTo: pinger@pinger.example.org\nSubject: hi\n\nbuy now\n")
	}
	for _, want := range []health.Level{health.OK, health.Warn} {
		h.d.ScanMail(context.Background())
		h.wantCheck("mailbox_scan", want, "more mail has come in than a scan handles")
		h.clock.Advance(6 * time.Minute)
	}
	for range 4 {
		h.d.ScanMail(context.Background())
	}
	if c := h.checks()["mailbox_scan"]; c.State != health.OK || c.Detail != "last good scan 0s ago" {
		t.Errorf("all read: %+v", c)
	}
}

func TestHealthBounces(t *testing.T) {
	h, _, _ := healthHarness(t)
	h.wantCheck("bounces", health.OK, "none")
	bounceTo, _ := h.d.minter.Address(token.Token{Kind: token.KindBounce, ID: 1, Time: h.clock.Now().Add(-time.Hour)})
	h.deliver("From: MAILER-DAEMON@relay.example\nX-Original-To: " + bounceTo + "\nSubject: Undelivered Mail\n\nsorry\n")
	state := filepath.Join(h.cfg.Paths.StateDir, "state.json")
	os.Remove(state)
	os.Mkdir(state, 0o700) // so it can't be written
	h.d.ScanMail(context.Background())
	os.Remove(state)
	h.d.ScanMail(context.Background()) // tried again, not lost
	h.wantCheck("bounces", health.Warn, "yamn@virebent.art")
	h.restart()
	h.wantCheck("bounces", health.Warn, "yamn@virebent.art")
	last := h.clock.Now()
	h.d.recordBounce("yamn@virebent.art", last.Add(-time.Hour)) // an older one that is tried again
	h.d.st.View(func(st *store.State) {
		if at := st.Health.Bounces["yamn@virebent.art"]; !at.Equal(last) {
			t.Errorf("the last bounce was at %s, not %s", last, at)
		}
	})
	h.clock.Advance(25 * time.Hour)
	h.wantCheck("bounces", health.OK, "none")
}

func TestHealthNotify(t *testing.T) {
	h, _, _ := healthHarness(t)
	h.cfg.Health.Notify = "ops@example.org"
	h.restart()
	ctx := context.Background()
	h.d.ScanMail(ctx)
	h.d.BuildStats(h.clock.Now())
	mailsTo := func() []mailout.Mail {
		var ms []mailout.Mail
		for _, m := range h.mailer.take() {
			if m.Rcpt[0] == "ops@example.org" {
				ms = append(ms, m)
			}
		}
		return ms
	}
	h.d.Health(ctx, h.clock.Now())
	if ms := mailsTo(); len(ms) != 0 {
		t.Fatalf("mail while all is well:\n%s", ms[0].Data)
	}

	// The scan stops: one mail, not one per tick.
	h.clock.Advance(10 * time.Minute)
	h.d.BuildStats(h.clock.Now())
	h.d.Health(ctx, h.clock.Now())
	ms := mailsTo()
	if len(ms) != 1 || !strings.Contains(string(ms[0].Data), "Subject: go-echolot health: WARN (Test pinger)\n") ||
		!strings.Contains(string(ms[0].Data), "Changed:\n\nwarn  mailbox_scan") || ms[0].EnvelopeFrom != "pinger@pinger.example.org" {
		t.Fatalf("mails: %d\n%s", len(ms), ms)
	}
	if sent, _, _ := h.d.health.sends.Counts(h.clock.Now()); sent != 0 {
		t.Errorf("the health mail counts as a send: %d", sent)
	}
	h.clock.Advance(5 * time.Minute)
	h.d.BuildStats(h.clock.Now())
	h.d.Health(ctx, h.clock.Now())
	if ms := mailsTo(); len(ms) != 0 {
		t.Errorf("mailed again:\n%s", ms[0].Data)
	}
	// It goes crit 15 minutes later: within 6 hours of the last mail, so
	// it waits; also over a restart.
	h.clock.Advance(20 * time.Minute)
	h.restart()
	h.d.health.scanned(h.clock.Now().Add(-31*time.Minute), 0)
	h.d.BuildStats(h.clock.Now())
	h.d.Health(ctx, h.clock.Now())
	if ms := mailsTo(); len(ms) != 0 {
		t.Errorf("mailed within 6 h:\n%s", ms[0].Data)
	}
	// 6 hours after the first mail: crit is mailed.  The first try fails;
	// it's tried again 30 minutes later, not at every tick.
	h.clock.Advance(6 * time.Hour)
	h.d.BuildStats(h.clock.Now())
	h.mailer.fail = errors.New("sendmail: exit status 75")
	h.d.Health(ctx, h.clock.Now())
	if !strings.Contains(h.log.String(), "health mail not sent") {
		t.Error("the failed mail isn't logged")
	}
	h.mailer.fail = nil
	h.clock.Advance(5 * time.Minute)
	h.d.BuildStats(h.clock.Now())
	h.d.Health(ctx, h.clock.Now())
	if ms := mailsTo(); len(ms) != 0 {
		t.Errorf("retried at once:\n%s", ms[0].Data)
	}
	h.clock.Advance(25 * time.Minute)
	h.d.BuildStats(h.clock.Now())
	h.d.Health(ctx, h.clock.Now())
	if ms := mailsTo(); len(ms) != 1 || !strings.Contains(string(ms[0].Data), "crit  mailbox_scan") {
		t.Errorf("crit not mailed: %d %s", len(ms), ms)
	}
	// The scan comes back: ok is mailed 6 hours after the last mail.
	h.clock.Advance(time.Hour)
	h.d.ScanMail(ctx)
	h.d.BuildStats(h.clock.Now())
	h.d.Health(ctx, h.clock.Now())
	if ms := mailsTo(); len(ms) != 0 {
		t.Errorf("ok mailed within 6 h:\n%s", ms[0].Data)
	}
	h.clock.Advance(5 * time.Hour)
	h.d.ScanMail(ctx)
	h.d.BuildStats(h.clock.Now())
	h.d.Health(ctx, h.clock.Now())
	if ms := mailsTo(); len(ms) != 1 || !strings.Contains(string(ms[0].Data), "Subject: go-echolot health: OK") {
		t.Errorf("ok not mailed: %d %s", len(ms), ms)
	}
}

func TestHealthPeers(t *testing.T) {
	h, real, forged := healthHarness(t)
	now := h.clock.Now()
	mlist := func(gen time.Time) string {
		return "Stats-Version: 2.0\nGenerated: " + gen.UTC().Format("Mon 02 Jan 2006 15:04:05 GMT") + "\nMixmaster ...\n"
	}
	// Their key for victor is another one.
	other := replies.ParseKey([]byte(liveKey(t, "yamn4"))).Keys[0]
	other.Nick, other.Address = "victor", "yamn@virebent.art"
	ring, err := output.Pubring([]replies.ParsedKey{other})
	if err != nil {
		t.Fatal(err)
	}
	up, ringUp := true, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); !strings.HasPrefix(ua, "go-echolot/") {
			t.Errorf("User-Agent %q", ua)
		}
		switch r.URL.Path {
		case "/fresh/mlist2.txt":
			if !up {
				http.Error(w, "down", http.StatusBadGateway)
				return
			}
			fmt.Fprint(w, mlist(now.Add(-time.Hour)))
		case "/fresh/pubring.mix", "/stale/pubring.mix":
			if !ringUp {
				http.Error(w, "down", http.StatusBadGateway)
				return
			}
			w.Write(ring)
		case "/stale/mlist2.txt":
			fmt.Fprint(w, mlist(now.Add(-7*time.Hour)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	h.cfg.Peers = []config.Peer{
		{Name: "fresh", Mlist2: srv.URL + "/fresh/mlist2.txt"},
		{Name: "stale", Mlist2: srv.URL + "/stale/mlist2.txt"},
		{Name: "down", Mlist2: srv.URL + "/down/mlist2.txt"},
	}
	h.restart()
	h.wantCheck("peer_fresh", health.OK, "not fetched yet")
	h.d.CheckPeers(context.Background(), now)
	h.wantCheck("peer_fresh", health.OK, "generated 1h ago")
	h.wantCheck("peer_stale", health.Warn, "generated 7h ago")
	h.wantCheck("peer_down", health.Warn, "never fetched: 404 Not Found")
	h.wantCheck("key_agreement", health.OK, "fresh: yamn@virebent.art ours "+real+", theirs "+forged+"; not compared (stale): stale, down")
	if n := strings.Count(h.log.String(), "peer key disagreement"); n != 1 {
		t.Errorf("%d disagreements logged, want fresh's only", n)
	}
	h.st.View(func(st *store.State) {
		if k := st.Health.Peers["stale"].Keys; k != nil {
			t.Errorf("stale's keys kept: %q", k)
		}
	})

	// A fresh mlist2 alone doesn't make the old key comparison current.
	ringUp = false
	h.d.CheckPeers(context.Background(), now)
	if got := h.checks()["key_agreement"].Detail; got != "no disagreements; not compared (stale): stale, down; not compared (pubring.mix not fetched): fresh" {
		t.Errorf("after pubring failure: %s", got)
	}
	ringUp = true
	h.d.CheckPeers(context.Background(), now)
	h.wantCheck("key_agreement", health.OK, "fresh: yamn@virebent.art ours "+real)

	// fresh goes down: it ages from its last good fetch, over a restart.
	up = false
	h.clock.Advance(25 * time.Hour)
	h.restart()
	h.d.CheckPeers(context.Background(), h.clock.Now())
	h.wantCheck("peer_fresh", health.Warn, "generated 26h ago; the last fetch failed: ")
	h.wantCheck("key_agreement", health.OK, "no disagreements; not compared (stale): fresh, stale, down")
	// Its mlist2.txt comes back, its pubring doesn't: what it disagreed on
	// before it went stale stays gone.
	h.st.Update(func(st *store.State) error {
		st.Health.Peers["fresh"].Keys = []string{"old"}
		return nil
	})
	up, ringUp, now = true, false, h.clock.Now()
	h.d.CheckPeers(context.Background(), now)
	h.wantCheck("peer_fresh", health.OK, "generated 1h ago")
	h.wantCheck("key_agreement", health.OK, "not compared (pubring.mix not fetched): fresh")
	// A peer taken out of the config is forgotten.
	h.cfg.Peers = h.cfg.Peers[:1]
	h.restart()
	h.d.CheckPeers(context.Background(), h.clock.Now())
	h.st.View(func(st *store.State) {
		if len(st.Health.Peers) != 1 {
			t.Errorf("peers kept: %v", st.Health.Peers)
		}
	})
}

// TestHealthNotifyReadOnlyState: state.json can't be written (a full
// disk, say): the mail goes out once, not at every tick.
func TestHealthNotifyReadOnlyState(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into read-only directories")
	}
	h, _, _ := healthHarness(t)
	h.cfg.Health.Notify = "ops@example.org"
	h.restart()
	ctx := context.Background()
	os.Chmod(h.cfg.Paths.StateDir, 0o500)
	t.Cleanup(func() { os.Chmod(h.cfg.Paths.StateDir, 0o700) })
	h.clock.Advance(10 * time.Minute)
	for range 3 {
		h.d.Health(ctx, h.clock.Now())
		h.clock.Advance(2 * time.Minute)
	}
	n := 0
	for _, m := range h.mailer.take() {
		if m.Rcpt[0] == "ops@example.org" {
			n++
		}
	}
	if n != 1 || !strings.Contains(h.log.String(), "health mail not recorded in state.json") {
		t.Errorf("%d mails\n%s", n, h.log)
	}
}

// TestReplyClock: pings sent before a start count from it, but a daemon
// that restarts again and again with no reply still warns.
func TestReplyClock(t *testing.T) {
	h, _, _ := healthHarness(t)
	h.command("sendpings")
	h.d.markStart(h.clock.Now())
	for range 5 { // a restart every 2 hours
		h.clock.Advance(2 * time.Hour)
		h.restart()
		h.d.markStart(h.clock.Now())
	}
	h.wantCheck("ping_replies", health.Warn, "no ping reply for 10h")
	// A reply came after the last start: the next start resets the clock.
	out, _ := h.st.Pings("yamn@virebent.art", time.Time{})
	h.st.PingDone(out[0].ID, h.clock.Now(), 3600)
	h.clock.Advance(time.Hour)
	h.restart()
	h.d.markStart(h.clock.Now())
	h.wantCheck("ping_replies", health.OK, "last reply 1h ago")
}

// TestStartAfterPause: a time in which the pinger didn't run doesn't make the
// remailers' keys and confs too old, also when it starts twice, or first with
// a clock that is wrong.  A key that was silent before stays silent.
func TestStartAfterPause(t *testing.T) {
	const addr = "yamn@virebent.art"
	day := 24 * time.Hour
	for _, silent := range []bool{false, true} {
		h, old, next := healthHarness(t)
		asked := h.clock.Now().Add(-time.Hour)
		h.st.Update(func(st *store.State) error {
			r := st.Remailers[addr]
			r.Conf.LastUpdate = asked
			k := r.Keys[next]
			k.State, k.FirstSeen = store.KeyStateActive, asked
			k.ProvenAt, k.AnsweredAt = asked, asked
			if silent {
				k.AnsweredAt = asked.Add(-2 * day)
			}
			r.Keys[old].AnsweredAt = asked
			return nil
		})
		h.st.AddPing(store.Ping{Addr: addr, KeyID: old, Sent: h.clock.Now()})
		h.clock.Advance(6 * day)
		for _, wrong := range []time.Duration{30 * day, 0, 0} {
			h.restart()
			h.d.markStart(h.clock.Now().Add(wrong))
		}
		h.d.Daily(h.clock.Now())
		want := next
		if silent {
			want = old
		}
		h.st.View(func(st *store.State) {
			r := st.Remailers[addr]
			if k := keys.Publishable(r, h.clock.Now(), true); k == nil || k.KeyID != want || r.Conf == nil || !r.Conf.LastUpdate.Equal(asked) {
				t.Errorf("silent %v: published %+v, want %s; conf %+v", silent, k, want, r.Conf)
			}
			if k := keys.Publishable(r, h.clock.Now().Add(5*day), true); k != nil {
				t.Errorf("silent %v: 5 days later still %s", silent, k.KeyID)
			}
			// Only the start with the wrong clock.
			r.Pauses = store.Pauses{{From: asked, To: h.clock.Now().Add(30 * day)}}
			keys.Expire(st, h.clock.Now(), h.cfg.Keys)
			if len(r.Pauses) != 0 || r.Conf != nil {
				t.Errorf("silent %v: a pause in the future stays: %+v", silent, r)
			}
		})
	}
}

// TestSilence: while no ping of any remailer comes back, or none can be sent,
// the stats stay as they are, and the keys and TTLs too, whatever the daily job
// or a restart does.  Afterwards the pings of that time don't count.
func TestSilence(t *testing.T) {
	for _, sent := range []bool{true, false} {
		h, real, _ := healthHarness(t)
		nicks := []string{"bbb", "ccc"}
		h.st.Update(func(st *store.State) error {
			for _, nick := range nicks {
				r, _ := st.AddRemailer(nick+"@example.org", h.clock.Now())
				k := *st.Remailers["yamn@virebent.art"].Keys[real]
				k.Nick, k.Address, k.Expires = nick, r.Address, k.Expires.AddDays(90)
				r.Nick, r.PingIt, r.ShowIt, r.Fetch, r.Keys = nick, true, true, true, map[string]*store.Key{real: &k}
				r.Conf = &store.Conf{Nick: nick, Caps: "$remailer{\"" + nick + "\"} = \"<" + r.Address + ">\";", LastUpdate: h.clock.Now()}
			}
			return nil
		})
		ping := func(nick string) store.Ping {
			p, _ := h.st.AddPing(store.Ping{Addr: nick + "@example.org", KeyID: real, Counted: true, Sent: h.clock.Now()})
			return p
		}
		answer := func(nick string) {
			p := ping(nick)
			h.clock.Advance(time.Minute)
			h.st.PingDone(p.ID, h.clock.Now(), 60)
			h.st.Update(func(st *store.State) error {
				st.Remailers[p.Addr].Keys[real].AnsweredAt = p.Sent
				return nil
			})
		}
		file := func(name string) string {
			b, _ := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, name))
			return string(b)
		}
		stats := func() string {
			h.d.BuildStats(h.clock.Now())
			return file("mlist2.txt")
		}
		var held []string // pings that another one gives back late
		silent := func(days int) {
			before := file("mlist2.txt")
			for i := range days * 12 {
				for range 24 {
					h.clock.Advance(5 * time.Minute)
					h.d.Requests(context.Background(), h.clock.Now(), nil, false)
				}
				for _, nick := range nicks {
					if p := ping(nick); !sent {
						h.st.PingAborted(p.ID, "no mail")
					}
				}
				if i%50 == 20 {
					h.restart()
					h.d.markStart(h.clock.Now())
				}
				if i%12 == 5 && len(held) > 0 {
					h.receive(held[0])
					held = held[1:]
				}
				h.d.BuildKeys(h.clock.Now())
				if i%12 == 0 {
					h.d.Daily(h.clock.Now())
				}
				if now := stats(); i >= 3 && now != before {
					t.Fatalf("sent %v, after %d hours:\n%s\nbefore:\n%s", sent, 2*(i+1), now, before)
				} else {
					before = now
				}
				if ring := file("pubring.mix"); !strings.Contains(ring, "bbb") || !strings.Contains(ring, "ccc") {
					t.Fatalf("sent %v, after %d hours:\n%s", sent, 2*(i+1), ring)
				}
			}
		}
		// The first ping comes back, those sent shortly before it don't.
		recover := func() {
			h.clock.Advance(time.Minute)
			ping("bbb")
			ping("ccc")
			mail := h.ping("bbb@example.org", real)
			// While state.json can't be written, the ping waits.
			state := filepath.Join(h.cfg.Paths.StateDir, "state.json")
			os.Rename(state, state+".x")
			os.Mkdir(state, 0o700)
			last, _ := h.st.ReplyStatus()
			h.receive(mail)
			if now, _ := h.st.ReplyStatus(); !now.Equal(last) {
				t.Errorf("sent %v: the ping counts, but the pause isn't saved", sent)
			}
			os.Remove(state)
			os.Rename(state+".x", state)
			h.clock.Advance(time.Minute)
			h.d.ScanMail(context.Background())
			if now, _ := h.st.ReplyStatus(); now.Equal(last) {
				t.Errorf("sent %v: the ping is lost\n%s", sent, h.log)
			}
		}
		for range 8 {
			held = append(held, h.ping("yamn@virebent.art", real))
		}
		h.clock.Advance(time.Minute)
		answer("bbb")
		answer("ccc")
		stats()
		if sent {
			silent(14) // longer than the journal remembers the last reply
		} else {
			silent(55) // longer than a key is kept
		}
		recover()
		if !sent {
			answer("ccc") // or its key goes now
		}
		stats()
		silent(4)
		h.st.View(func(st *store.State) {
			if r := st.Remailers["ccc@example.org"]; r.Status != store.StatusActive || r.TTL < store.DefaultTTL-2 || r.Conf == nil {
				t.Errorf("sent %v: %+v", sent, r)
			}
		})
		recover()
		answer("bbb")
		answer("ccc")
		for l := range strings.Lines(stats()) {
			for _, nick := range nicks {
				if strings.HasPrefix(l, nick+" ") && !strings.Contains(l, "100.0%") {
					t.Errorf("sent %v, the pings of the outage count: %s", sent, l)
				}
			}
		}
		// Who is silent alone goes.
		for range 6 * 4 {
			h.clock.Advance(6 * time.Hour)
			ping("ccc")
			answer("bbb")
			stats()
		}
		h.d.BuildKeys(h.clock.Now())
		if ring := file("pubring.mix"); strings.Contains(ring, "ccc") || !strings.Contains(ring, "bbb") {
			t.Errorf("sent %v:\n%s", sent, ring)
		}
		// When the only one that answers stops too, the stats say so.
		h.st.Update(func(st *store.State) error {
			st.Remailers["ccc@example.org"].Keys[real].LastSeen = h.clock.Now()
			return nil
		})
		ping("bbb")
		h.clock.Advance(8 * time.Hour)
		if n := h.d.BuildStats(h.clock.Now()); n != 0 {
			t.Errorf("sent %v: the stats of one that is silent alone: %d failed", sent, n)
		}
	}
}

// TestStatsWithoutReplies: when no ping of any remailer comes back, the
// published stats stay as they are.
func TestStatsWithoutReplies(t *testing.T) {
	h, real, _ := healthHarness(t)
	h.st.Update(func(st *store.State) error { // a second one that is pinged
		r, err := st.AddRemailer("b@example.org", h.clock.Now())
		if err != nil {
			return err
		}
		k := *st.Remailers["yamn@virebent.art"].Keys[real]
		k.Address = r.Address
		r.PingIt, r.Keys = true, map[string]*store.Key{real: &k}
		return nil
	})
	file := filepath.Join(h.cfg.Paths.ResultsDir, "mlist2.txt")
	h.d.BuildStats(h.clock.Now())
	first, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	h.command("sendpings")
	out, _ := h.st.Pings("yamn@virebent.art", time.Time{})
	for _, tc := range []struct {
		after  time.Duration
		failed int
	}{{2 * time.Hour, 0}, {2 * time.Hour, 1}} {
		h.clock.Advance(tc.after)
		if n := h.d.BuildStats(h.clock.Now()); n != tc.failed {
			t.Errorf("after %s: %d failed\n%s", tc.after, n, h.log)
		}
	}
	second, _ := os.ReadFile(file)
	h.st.PingDone(out[0].ID, h.clock.Now(), 60)
	if n := h.d.BuildStats(h.clock.Now()); n != 0 {
		t.Errorf("a ping came back: %d failed", n)
	}
	if third, _ := os.ReadFile(file); bytes.Equal(first, second) || bytes.Equal(second, third) {
		t.Errorf("%s\n%s\n%s", first, second, third)
	}
}

// TestPeerFuture: a peer's Generated: in the future counts as the time
// of the fetch, so the peer still goes stale when it's down.
func TestPeerFuture(t *testing.T) {
	h, _, _ := healthHarness(t)
	up := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, "Stats-Version: 2.0\nGenerated: Fri 01 Jan 2100 00:00:00 GMT\n")
	}))
	defer srv.Close()
	h.cfg.Peers = []config.Peer{{Name: "ahead", Mlist2: srv.URL + "/mlist2.txt"}}
	h.restart()
	h.d.CheckPeers(context.Background(), h.clock.Now())
	h.wantCheck("peer_ahead", health.OK, "generated 0s ago")
	up = false
	h.clock.Advance(25 * time.Hour)
	h.d.CheckPeers(context.Background(), h.clock.Now())
	h.wantCheck("peer_ahead", health.Warn, "generated 25h ago")
}

func TestHealthDailyStatus(t *testing.T) {
	h := newHarness(t, false) // starts 2026-10-22 00:00 UTC
	ctx := context.Background()
	daily := func() []mailout.Mail {
		var ms []mailout.Mail
		for _, m := range h.mailer.take() {
			if m.Rcpt[0] == "ops@example.org" && strings.Contains(string(m.Data), "Subject: go-echolot daily status: ") {
				ms = append(ms, m)
			}
		}
		return ms
	}
	tick := func(d time.Duration) []mailout.Mail {
		h.t.Helper()
		h.clock.Advance(d)
		h.d.Health(ctx, h.clock.Now())
		return daily()
	}

	// Unset: off, with a warning; set without notify: off, with a warning.
	h.d.warnDailyStatus()
	if !strings.Contains(h.log.String(), "daily status mail is off: set health.daily_status_mail") {
		t.Errorf("no warning without daily_status_mail:\n%s", h.log)
	}
	h.cfg.Health.DailyStatusMail = "15"
	h.restart()
	h.d.warnDailyStatus()
	if !strings.Contains(h.log.String(), "health.notify is empty") {
		t.Errorf("no warning without notify:\n%s", h.log)
	}
	if ms := tick(4 * time.Hour); len(ms) != 0 {
		t.Fatalf("daily mail without notify:\n%s", ms[0].Data)
	}

	// On at 03:15 (the default hour), started at 04:00: the first mail is
	// the next day at 03:15, not at once.
	h.cfg.Health.Notify = "ops@example.org"
	h.restart()
	h.d.warnDailyStatus()
	if !strings.Contains(h.log.String(), "at=\"03:15 UTC\"") {
		t.Errorf("start log doesn't name the time:\n%s", h.log)
	}
	if ms := tick(0); len(ms) != 0 {
		t.Fatalf("daily mail at the start:\n%s", ms[0].Data)
	}
	if ms := tick(23*time.Hour + 14*time.Minute); len(ms) != 0 { // 03:14
		t.Fatalf("daily mail before 03:15:\n%s", ms[0].Data)
	}
	ms := tick(time.Minute) // 03:15
	if len(ms) != 1 || !strings.Contains(string(ms[0].Data), "running since 2026-10-22T04:00:00Z") ||
		!strings.Contains(string(ms[0].Data), "The whole status") || ms[0].EnvelopeFrom != "pinger@pinger.example.org" {
		t.Fatalf("daily mails: %d %s", len(ms), ms)
	}
	if sent, _, _ := h.d.health.sends.Counts(h.clock.Now()); sent != 0 {
		t.Errorf("the daily mail counts as a send: %d", sent)
	}
	if ms := tick(2 * time.Minute); len(ms) != 0 {
		t.Errorf("daily mail sent again:\n%s", ms[0].Data)
	}
	// A restart doesn't send it again.
	h.restart()
	if ms := tick(time.Minute); len(ms) != 0 {
		t.Errorf("daily mail sent again after a restart:\n%s", ms[0].Data)
	}

	// Down over 03:15 the next day: sent once it is back.
	h.clock.Advance(24 * time.Hour) // 03:18 on 10-24
	h.restart()
	if ms := tick(0); len(ms) != 1 {
		t.Errorf("no daily mail after the downtime: %d", len(ms))
	}

	// A failed send is tried again 30 minutes later, not at every tick.
	h.mailer.fail = errors.New("sendmail: exit status 75")
	if ms := tick(24 * time.Hour); len(ms) != 0 { // 03:18 on 10-25
		t.Fatalf("failed mail delivered:\n%s", ms[0].Data)
	}
	if !strings.Contains(h.log.String(), "daily status mail not sent") {
		t.Error("the failed daily mail isn't logged")
	}
	h.mailer.fail = nil
	if ms := tick(10 * time.Minute); len(ms) != 0 {
		t.Errorf("retried at once:\n%s", ms[0].Data)
	}
	if ms := tick(20 * time.Minute); len(ms) != 1 {
		t.Errorf("not retried after 30 minutes: %d", len(ms))
	}
}

// TestHealthSubjectLongestSitename: the health and daily mails of a pinger
// with the longest sitename config allows can still be composed.
func TestHealthSubjectLongestSitename(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	for _, l := range []health.Level{health.OK, health.Warn, health.Crit} {
		c := health.Check{Name: "x", State: l, Detail: "d"}
		r := health.NewReport(strings.Repeat("x", config.MaxSitename), "v", now, []health.Check{c})
		daily, body := health.Daily(r, now)
		digest, _ := health.Digest(r, []health.Check{c})
		for _, s := range []string{daily, digest} {
			if _, err := mailout.ComposeRequest("pinger@example.org", "ops@example.org", ascii(s), []byte(ascii(string(body))), now, "example.org"); err != nil {
				t.Errorf("%s: %v", l, err)
			}
		}
	}
}

// TestPeerErrorText: a peer's HTTP status text can't put control
// characters into the status.
func TestPeerErrorText(t *testing.T) {
	h, _, _ := healthHarness(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		fmt.Fprint(c, "HTTP/1.1 503 \x1b]2;owned\a\xff\u202e down\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}))
	defer srv.Close()
	h.cfg.Peers = []config.Peer{{Name: "bad", Mlist2: srv.URL + "/mlist2.txt"}}
	h.restart()
	h.d.CheckPeers(context.Background(), h.clock.Now())
	h.wantCheck("peer_bad", health.Warn, "never fetched: 503 Service Unavailable")
	if got := bounded(strings.Repeat("é", 150)); len(got) != 203 || !strings.HasSuffix(got, "é...") {
		t.Errorf("cut: %d %q", len(got), got)
	}
}

// TestHostilePeer: what one peer sends can't fill the log, nor keep what the
// others sent from being saved.
func TestHostilePeer(t *testing.T) {
	h, _, _ := healthHarness(t)
	now := h.clock.Now()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		long := strings.Repeat("x", 60_000) // fits into the response header
		switch r.URL.Path {
		case "/good/mlist2.txt":
			fmt.Fprintf(w, "Generated: %s\n", now.Add(-time.Hour).UTC().Format("Mon 02 Jan 2006 15:04:05 GMT"))
		case "/odd/mlist2.txt": // the year -1 in UTC
			fmt.Fprint(w, "Generated: Sat, 01 Jan 0000 00:30:00 +0500\n")
		case "/odd/pubring.mix":
			http.Redirect(w, r, "http://other.example/"+long, http.StatusFound)
		case "/huge/mlist2.txt":
			w.Header().Set("X", strings.Repeat("x", 1<<20))
		default:
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			fmt.Fprintf(c, "HTTP/1.1 503 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", long)
		}
	}))
	defer srv.Close()
	h.cfg.Peers = nil
	for _, n := range []string{"good", "odd", "huge", "long"} {
		h.cfg.Peers = append(h.cfg.Peers, config.Peer{Name: n, Mlist2: srv.URL + "/" + n + "/mlist2.txt"})
	}
	h.restart()
	before := h.log.Len()
	h.d.CheckPeers(context.Background(), now)
	h.wantCheck("peer_good", health.OK, "generated 1h ago")
	h.wantCheck("peer_odd", health.Warn, "can't read the time")
	h.wantCheck("peer_huge", health.Warn, "no usable answer")
	if n := h.log.Len() - before; n > 8<<10 {
		t.Errorf("%d bytes logged", n)
	}
}

// TestPublicStatus: status.json is public.  It names a remailer the
// published files don't list by its id only, and shows no local path and no
// address of our network.
func TestPublicStatus(t *testing.T) {
	h, _, _ := healthHarness(t)
	const hidden, keyid = "secret@example.org", "0123456789abcdef0123456789abcdef"
	h.command("add", hidden, "stealth")
	h.cfg.Peers = []config.Peer{{Name: "down", Mlist2: "http://127.0.0.1:1/mlist2.txt?key=hunter2"}, {Name: "lost", Mlist2: "http://peer.example/mlist2.txt"}}
	h.restart()
	h.d.httpClient = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "peer.example:80" {
			return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Name: "proxy.internal", Server: "10.9.8.7:53",
				Err: "read udp 10.1.1.1:5->10.9.8.7:53: i/o timeout", IsTimeout: true}}
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}}
	now, id := h.clock.Now(), 0
	h.st.Update(func(st *store.State) error {
		r := st.Remailers[hidden]
		r.Conf = &store.Conf{Nick: "stealth", Caps: `$remailer{"stealth"} = "<secret@example.org> testing";`, LastUpdate: now}
		id = r.ID
		st.Pending = []store.PendingChange{
			{Address: hidden, Kind: store.PendingNickChange, Old: "stealth", New: "stealth2", Since: now},
			{Address: hidden, Kind: store.PendingKeyChange, New: keyid, Since: now},
			{Address: "yamn@virebent.art", Kind: store.PendingNickChange, Old: "victor", New: "victor2", Since: now},
		}
		return nil
	})
	h.d.recordBounce(hidden, now)
	h.d.recordBounce("yamn@virebent.art", now)
	h.d.recordBounce("deleted1@example.org", now.Add(-25*time.Hour))
	h.d.recordBounce("deleted2@example.org", now.Add(-2*time.Hour))
	h.d.CheckPeers(context.Background(), now)
	if err := os.MkdirAll(filepath.Join(h.cfg.Paths.ResultsDir, "mlist2.txt"), 0o755); err != nil { // can't be read
		t.Fatal(err)
	}
	h.wantCheck("pending", health.Warn, fmt.Sprintf(": remailer id %d: nick, remailer id %[1]d: key, yamn@virebent.art: nick victor2", id))
	for range 20 { // the newest bounce of a name counts, in any order
		h.wantCheck("bounces", health.Warn, fmt.Sprintf("a deleted remailer, remailer id %d, yamn@virebent.art", id))
	}
	h.wantCheck("mlist2_age", health.OK, "mlist2.txt: is a directory") // not crit yet: just started
	h.wantCheck("peer_down", health.Warn, "never fetched: no usable answer (the log has why)")
	h.wantCheck("peer_lost", health.Warn, "never fetched: timed out")
	b, err := h.d.Health(context.Background(), now).JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"secret", "stealth", keyid, h.dir, "127.0.0.1", "10.9.8.7", "10.1.1.1", "proxy.internal", "hunter2", "deleted1", "deleted2"} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("%q in the public status:\n%s", s, b)
		}
	}
}
