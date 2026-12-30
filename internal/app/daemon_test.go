package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-while/go-echolot/internal/config"
	"github.com/go-while/go-echolot/internal/keys"
	"github.com/go-while/go-echolot/internal/mailout"
	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/sched"
	"github.com/go-while/go-echolot/internal/store"
	"github.com/go-while/go-echolot/internal/token"
)

// Phase 1 end to end (design §12.3 step 6): requests go out through a
// fake mailer, a fake remailer answers into the Maildir with real yamn
// replies, and the daemon turns them into a keyring.

// fakeMailer records what would have been sent.
type fakeMailer struct {
	mu    sync.Mutex
	sent  []mailout.Mail
	fail  error
	block bool   // wait for the context, like a tarpit
	stop  func() // called when a send starts to wait
}

func (f *fakeMailer) Send(ctx context.Context, m mailout.Mail) error {
	if f.block {
		if f.stop != nil {
			f.stop()
		}
		<-ctx.Done()
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.sent = append(f.sent, m)
	return nil
}

func (f *fakeMailer) take() []mailout.Mail {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sent
	f.sent = nil
	return s
}

type harness struct {
	t      *testing.T
	dir    string
	cfg    *config.Config
	st     *store.Store
	mailer *fakeMailer
	clock  *sched.Fake
	d      *Daemon
	log    *bytes.Buffer
}

// e2eStart is midnight UTC of the day testdata/pubrings was fetched.
var e2eStart = time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC)

func newHarness(t *testing.T, requireProof bool) *harness {
	t.Helper()
	return newHarnessAt(t, requireProof, e2eStart)
}

func newHarnessAt(t *testing.T, requireProof bool, start time.Time) *harness {
	t.Helper()
	dir := t.TempDir()
	ini := fmt.Sprintf(`[pinger]
sitename = Test pinger
address = pinger@pinger.example.org
operator_address = remops@example.org
[paths]
state_dir = %s
results_dir = %s
[keys]
require_proof = %v
`, filepath.Join(dir, "state"), filepath.Join(dir, "www"), requireProof)
	cfg, err := config.Parse("test.ini", []byte(ini))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, dir: dir, cfg: cfg, mailer: &fakeMailer{}, clock: sched.NewFake(start), log: &bytes.Buffer{}}
	for _, sub := range []string{"new", "cur", "tmp"} {
		os.MkdirAll(filepath.Join(cfg.Paths.Maildir, sub), 0o700)
	}
	h.open()
	return h
}

func (h *harness) open() {
	h.t.Helper()
	st, err := store.Open(h.cfg.Paths.StateDir, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	h.st = st
	h.t.Cleanup(func() { st.Close() })
	log := slogText(h.log)
	if h.d, err = NewDaemon(h.cfg, st, h.mailer, log, h.clock); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) command(verb string, args ...string) []string {
	return h.d.Command(context.Background(), Command{Verb: verb, Args: args}, h.clock.Now())
}

// ticks runs the request job for every tick in [from, from+d).
func (h *harness) ticks(from time.Time, d time.Duration) {
	for at := from; at.Before(from.Add(d)); at = at.Add(h.cfg.Schedule.Tick) {
		h.clock.Advance(at.Sub(h.clock.Now()))
		h.d.Tick(context.Background(), at)
	}
}

// liveKey returns the pubring entry of nick from testdata, as the body of
// yamn's key reply (Y:server.go: prefix, then key.txt).
func liveKey(t *testing.T, nick string) string {
	for _, f := range []string{"replies/t_65.key", "pubrings/mixmin.mix"} {
		data, _ := os.ReadFile("../../testdata/" + f)
		for _, k := range replies.ParseKey(data).Keys {
			if k.Nick == nick {
				return fmt.Sprintf("Here is the Mixmaster key:\n\n=-=-=-=-=-=-=-=-=-=-=-=\n%s\n\n-----Begin Mix Key-----\n%s\n%x\n-----End Mix Key-----\n\n",
					k.String(), k.KeyID, k.PK)
			}
		}
	}
	t.Fatalf("no key for %s", nick)
	return ""
}

// remailer answers requests like a yamn remailer would.
type remailer struct {
	nick, addr string
	keyReply   string
}

func (h *harness) answer(m mailout.Mail, rems map[string]remailer, body func(r remailer, subject string) string) {
	h.t.Helper()
	msg, err := mail.ReadMessage(bytes.NewReader(m.Data))
	if err != nil {
		h.t.Fatal(err)
	}
	r := rems[m.Rcpt[0]]
	b := body(r, msg.Header.Get("Subject"))
	if b == "" {
		return
	}
	reply := fmt.Sprintf("From: %s\nTo: %s\nSubject: reply\nDate: %s\n\n%s",
		r.addr, msg.Header.Get("From"), h.clock.Now().Format(time.RFC1123Z), b)
	h.deliver(reply)
}

var deliverN int

func (h *harness) deliver(mailText string) {
	deliverN++
	path := filepath.Join(h.cfg.Paths.Maildir, "new", fmt.Sprintf("%d.%d.test", h.clock.Now().Unix(), deliverN))
	if err := os.WriteFile(path, []byte(mailText), 0o600); err != nil {
		h.t.Fatal(err)
	}
	os.Chtimes(path, h.clock.Now(), h.clock.Now())
}

func yamnReply(r remailer, subject string) string {
	switch subject {
	case "remailer-key":
		return r.keyReply
	case "remailer-conf":
		return fmt.Sprintf("Remailer-Type: Mixmaster 0.2.7\nSupported Formats:\n   Mixmaster\n\n$remailer{\"%s\"} = \"<%s> v2\";\n\nSUPPORTED MIXMASTER (TYPE II) REMAILERS\n", r.nick, r.addr)
	case "remailer-help":
		return "help text\n"
	}
	return "" // adminkey: this remailer has none
}

func TestEndToEnd(t *testing.T) {
	h := newHarness(t, false) // phase 1: no pings, so no proof
	rems := map[string]remailer{
		"yamn@virebent.art": {"victor", "yamn@virebent.art", liveKey(t, "victor")},
		"yamn4@mixmin.net":  {"yamn4", "yamn4@mixmin.net", liveKey(t, "yamn4")},
	}
	h.command("add", "yamn@virebent.art")
	h.command("add", "yamn4@mixmin.net", "yamn4")

	// One day of ticks: every remailer gets 12 key requests and one conf
	// request, each from its own token address.
	h.ticks(e2eStart, 24*time.Hour)
	sent := h.mailer.take()
	count := map[string]int{}
	froms := map[string]bool{}
	for _, m := range sent {
		msg, _ := mail.ReadMessage(bytes.NewReader(m.Data))
		subj, from := msg.Header.Get("Subject"), msg.Header.Get("From")
		count[m.Rcpt[0]+" "+subj]++
		if froms[from] {
			t.Errorf("token address used twice: %s", from)
		}
		froms[from] = true
		tok, err := h.d.minter.Verify(from, h.clock.Now())
		if err != nil || "remailer-"+string(tok.Kind) != subj {
			t.Errorf("From %s: %+v, %v", from, tok, err)
		}
		if btok, err := h.d.minter.Verify(m.EnvelopeFrom, h.clock.Now()); err != nil || btok.Kind != token.KindBounce || btok.ID != tok.ID {
			t.Errorf("envelope %s: %+v, %v", m.EnvelopeFrom, btok, err)
		}
		if !bytes.Contains(m.Data, []byte("\tnot a remailer\n")) || !bytes.Contains(m.Data, []byte(m.Rcpt[0]+" is a remailer")) {
			t.Errorf("request text:\n%s", m.Data)
		}
	}
	for addr := range rems {
		if count[addr+" remailer-key"] != 12 || count[addr+" remailer-conf"] != 1 {
			t.Errorf("%s: %v", addr, count)
		}
	}
	h.st.View(func(st *store.State) {
		if r := st.Remailers["yamn@virebent.art"]; r.TTL != store.DefaultTTL-1 {
			t.Errorf("TTL after one unanswered conf request: %d", r.TTL)
		}
	})

	// The remailers answer the requests of the last two hours; one bad
	// mail and one bounce arrive too.
	var recent []mailout.Mail
	for _, m := range sent {
		msg, _ := mail.ReadMessage(bytes.NewReader(m.Data))
		if tok, _ := h.d.minter.Verify(msg.Header.Get("From"), h.clock.Now()); tok.Time.After(h.clock.Now().Add(-2*time.Hour)) || tok.Kind == token.KindConf {
			recent = append(recent, m)
		}
	}
	for _, m := range recent {
		h.answer(m, rems, yamnReply)
	}
	h.deliver("From: spam@example.com\nTo: pinger@pinger.example.org\nSubject: hi\n\nbuy now\n")
	bounceTo, _ := h.d.minter.Address(token.Token{Kind: token.KindBounce, ID: 1, Time: h.clock.Now().Add(-time.Hour)})
	h.deliver("From: MAILER-DAEMON@relay.example\nX-Original-To: " + bounceTo + "\nSubject: Undelivered Mail\n\nsorry\n")
	h.d.ScanMail(context.Background())

	entries, _ := os.ReadDir(filepath.Join(h.cfg.Paths.Maildir, "new"))
	if len(entries) != 0 {
		t.Errorf("mail left in new/: %v", entries)
	}
	errs, _ := os.ReadDir(filepath.Join(h.cfg.Paths.StateDir, "mail-errors"))
	if len(errs) != 4 { // the spam and the bounce, each with its .reason file
		t.Errorf("mail-errors: %v", errs)
	}
	if !strings.Contains(h.log.String(), "msg=bounce") {
		t.Errorf("bounce not logged:\n%s", h.log)
	}
	h.st.View(func(st *store.State) {
		v := st.Remailers["yamn@virebent.art"]
		if v.Nick != "victor" || v.Conf == nil || len(v.Keys) != 1 || v.TTL != store.DefaultTTL {
			t.Errorf("victor: %+v", v)
		}
	})
	if _, err := os.Stat(filepath.Join(h.cfg.Paths.StateDir, "thesaurus", "1.key")); err != nil {
		t.Errorf("thesaurus: %v", err)
	}

	// The keyring is the live entries of both remailers, byte for byte.
	h.d.BuildKeys(h.clock.Now())
	ring, _ := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, "pubring.mix"))
	want := liveKey(t, "victor") + liveKey(t, "yamn4")
	want = strings.ReplaceAll(want, "Here is the Mixmaster key:\n\n=-=-=-=-=-=-=-=-=-=-=-=\n", "")
	if string(ring) != want {
		t.Errorf("pubring.mix:\n%s\nwant\n%s", ring, want)
	}
	if _, err := os.Stat(filepath.Join(h.cfg.Paths.ResultsDir, "pubring.mix.meta")); err != nil {
		t.Errorf("meta: %v", err)
	}

	// Y-03: a forged key for victor on a valid token stays quarantined.
	forged := strings.ReplaceAll(liveKey(t, "yamn4"), "yamn4 yamn4@mixmin.net", "victor yamn@virebent.art")
	tokAddr, _ := h.d.minter.Address(token.Token{Kind: token.KindKey, ID: 1, Time: h.clock.Now()})
	h.clock.Advance(time.Minute)
	h.deliver("From: yamn@virebent.art\nTo: " + tokAddr + "\nSubject: Remailer key\n\n" + forged)
	h.d.ScanMail(context.Background())
	h.d.BuildKeys(h.clock.Now())
	if again, _ := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, "pubring.mix")); !bytes.Equal(again, ring) {
		t.Errorf("forged key changed the keyring:\n%s", again)
	}
	var out bytes.Buffer
	h.st.View(func(st *store.State) { WriteStatus(&out, st, h.clock.Now(), false, "") })
	if !strings.Contains(out.String(), "pending changes") {
		t.Errorf("status:\n%s", out.String())
	}

	// "not a remailer" from yamn4: no more requests to it.
	notAddr, _ := h.d.minter.Address(token.Token{Kind: token.KindConf, ID: 2, Time: h.clock.Now()})
	h.deliver("From: yamn4@mixmin.net\nTo: " + notAddr + "\nSubject: Re: remailer-conf\n\nnot a remailer\n")
	h.d.ScanMail(context.Background())
	h.mailer.take()
	h.ticks(h.clock.Now().Truncate(5*time.Minute).Add(5*time.Minute), 24*time.Hour)
	for _, m := range h.mailer.take() {
		if m.Rcpt[0] == "yamn4@mixmin.net" {
			t.Fatal("request sent after \"not a remailer\"")
		}
	}

	// A command spooled by the CLI while the daemon runs.
	if err := Spool(h.cfg.Paths.StateDir, Command{Verb: "add", Args: []string{"nyam@remailer.frell.eu.org"}}, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	h.d.Commands(context.Background(), h.clock.Now())
	if cmds, _ := ReadSpool(h.cfg.Paths.StateDir); len(cmds) != 0 {
		t.Errorf("spool not emptied: %v", cmds)
	}

	// Restart: everything is still there.
	h.st.Close()
	h.open()
	h.st.View(func(st *store.State) {
		if len(st.Remailers) != 3 || st.Remailers["yamn4@mixmin.net"].Status != store.StatusNotARemailer {
			t.Errorf("after restart: %+v", st.Remailers)
		}
	})
	h.d.Daily(h.clock.Now())
}

// TestRequireProof: with keys.require_proof (from phase 2 on) nothing is
// published before a ping came back, but the private keyring is empty too.
func TestRequireProof(t *testing.T) {
	h := newHarness(t, true)
	h.command("add", "yamn@virebent.art")
	h.command("getkeyconf")
	rems := map[string]remailer{"yamn@virebent.art": {"victor", "yamn@virebent.art", liveKey(t, "victor")}}
	for _, m := range h.mailer.take() {
		h.answer(m, rems, yamnReply)
	}
	h.d.ScanMail(context.Background())
	h.command("buildkeys")
	ring, err := os.ReadFile(filepath.Join(h.cfg.Paths.ResultsDir, "pubring.mix"))
	if err != nil || len(ring) != 0 {
		t.Errorf("pubring.mix before any proof: %v %q", err, ring)
	}
}

func TestSendFailures(t *testing.T) {
	h := newHarness(t, false)
	h.command("add", "yamn@virebent.art")
	h.mailer.fail = fmt.Errorf("relay down: %w", mailout.ErrTemporary)
	h.command("getkeyconf")
	h.st.View(func(st *store.State) {
		if r := st.Remailers["yamn@virebent.art"]; r.TTL != store.DefaultTTL {
			t.Errorf("TTL changed by our own failure: %d", r.TTL)
		}
	})
	if !strings.Contains(h.log.String(), "request not sent") {
		t.Errorf("log:\n%s", h.log)
	}
}

func TestRunStops(t *testing.T) {
	h := newHarness(t, false)
	h.d.clock = sched.RealClock()
	h.d.loop = sched.New(h.d.clock, nil)
	ctx, cancel := context.WithCancel(context.Background())
	hup := make(chan os.Signal, 1)
	done := make(chan error, 1)
	go func() { done <- h.d.Run(ctx, hup) }()
	hup <- os.Interrupt // any signal on the channel runs the spool
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't stop")
	}
}

func slogText(w *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(&lockedWriter{w: w}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestRequestRules(t *testing.T) {
	h := newHarness(t, false)
	h.command("add", "yamn@virebent.art")
	ttl := func() (int, int) {
		var a, b int
		h.st.View(func(st *store.State) { r := st.Remailers["yamn@virebent.art"]; a, b = r.TTL, r.ResurrectionTTL })
		return a, b
	}

	// Manual requests never change TTLs, also in "ttl timeout".
	h.st.Update(func(st *store.State) error {
		st.Remailers["yamn@virebent.art"].Status = store.StatusTTLTimeout
		return nil
	})
	for range 3 {
		h.command("getkeyconf")
	}
	if a, b := ttl(); a != store.DefaultTTL || b != store.DefaultResurrectionTTL {
		t.Errorf("TTLs after manual requests: %d %d", a, b)
	}
	// Three runs in the same second: still a new address each time.
	seen := map[string]bool{}
	for _, m := range h.mailer.take() {
		msg, _ := mail.ReadMessage(bytes.NewReader(m.Data))
		for _, a := range []string{msg.Header.Get("From"), m.EnvelopeFrom + " (envelope)"} {
			if seen[a] {
				t.Errorf("address used twice: %s", a)
			}
			seen[a] = true
		}
	}
	if len(seen) != 12 {
		t.Errorf("%d distinct addresses, want 12", len(seen))
	}

	// A permanent refusal counts like a conf request without a reply.
	h.st.Update(func(st *store.State) error { st.Remailers["yamn@virebent.art"].Status = store.StatusActive; return nil })
	h.mailer.fail = fmt.Errorf("550 no such user: %w", mailout.ErrPermanent)
	h.ticks(e2eStart, 24*time.Hour)
	if a, _ := ttl(); a != store.DefaultTTL-1 {
		t.Errorf("TTL after a refused conf request: %d", a)
	}
	if !strings.Contains(h.log.String(), "request refused") {
		t.Errorf("log:\n%s", h.log)
	}
}

// TestTickBudget: a tarpit can't hold the request job longer than a tick.
func TestTickBudget(t *testing.T) {
	h := newHarness(t, false)
	h.command("add", "yamn@virebent.art")
	h.command("add", "yamn4@mixmin.net")
	h.mailer.block = true
	h.d.tickBudget = 50 * time.Millisecond
	start := time.Now()
	h.ticks(e2eStart, 24*time.Hour)
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("a day of ticks against a tarpit took %s", d)
	}
	if !strings.Contains(h.log.String(), "requests left for their next slot") {
		t.Errorf("log:\n%s", h.log)
	}
}

// TestSystemdNotify: READY and STOPPING reach systemd, and NOTIFY_SOCKET
// stays set so the watchdog can be fed.
func TestSystemdNotify(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	t.Setenv("NOTIFY_SOCKET", sock)
	h := newHarness(t, false)
	h.d.clock = sched.RealClock()
	h.d.loop = sched.New(h.d.clock, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.d.Run(ctx, nil) }()
	buf := make([]byte, 256)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := conn.Read(buf)
	if string(buf[:n]) != "READY=1" {
		t.Errorf("first message %q", buf[:n])
	}
	if os.Getenv("NOTIFY_SOCKET") == "" {
		t.Error("NOTIFY_SOCKET unset: the watchdog would never be fed")
	}
	cancel()
	<-done
	n, _ = conn.Read(buf)
	if string(buf[:n]) != "STOPPING=1" {
		t.Errorf("last message %q", buf[:n])
	}
}

// TestExtraConfOnce: the extra conf request goes out once a day at most, also
// when it fails and when every reply has other options again.
func TestExtraConfOnce(t *testing.T) {
	const addr = "yamn4@mixmin.net"
	for _, tc := range []struct {
		name  string
		fail  error // of the first one
		again bool  // every reply has other options again
		full  bool  // state.json can't be written
	}{
		{"fails for the moment", errors.New("450 later"), false, false},
		{"not tried, mail.max_per_hour is reached", mailout.ErrRateLimited, false, false},
		{"other options in every reply", nil, true, false},
		{"can't be recorded", nil, false, true},
	} {
		h := newHarness(t, false)
		h.command("add", addr, "yamn4")
		other := func() {
			h.st.Update(func(st *store.State) error {
				st.Remailers[addr].NewConf = &store.Conf{LastUpdate: h.clock.Now()}
				return nil
			})
		}
		tick := h.cfg.Schedule.Tick
		daily := func() bool {
			return sched.Due(h.d.schedKey, addr+"|conf", h.clock.Now(), h.cfg.Schedule.ConfRequestInterval, tick)
		}
		other()
		if tc.full {
			file := filepath.Join(h.cfg.Paths.StateDir, "state.json")
			os.Remove(file)
			os.Mkdir(file, 0o700)
		}
		h.clock.Advance(30 * time.Minute)
		h.mailer.fail = tc.fail
		h.d.Requests(context.Background(), h.clock.Now(), nil, false)
		h.mailer.fail = nil
		n, want := 0, 0
		if tc.fail == nil {
			if !tc.full {
				want++ // the first one went out
			}
			if daily() {
				want++
			}
		}
		h.st.View(func(st *store.State) {
			if tc.fail == mailout.ErrRateLimited && st.Remailers[addr].ConfAsked.IsZero() {
				want++ // another request was due before it and stopped there: next tick
			}
		})
		for {
			for _, m := range h.mailer.take() {
				if bytes.Contains(m.Data, []byte("\nSubject: remailer-conf\n")) {
					n++
					if tc.again {
						other()
					}
				}
			}
			h.clock.Advance(tick)
			if !h.clock.Now().Before(e2eStart.Add(24 * time.Hour)) {
				break
			}
			if daily() {
				want++
			}
			h.d.Requests(context.Background(), h.clock.Now(), nil, false)
		}
		if n != want {
			t.Errorf("%s: %d conf requests, want %d", tc.name, n, want)
		}
	}
}

// TestNewConf: after a conf with other options, which waits for a second one,
// the conf is asked for once more, 30 minutes after the first request or as
// soon as the daemon has read the reply.  Only the daily request counts for
// the TTL.
func TestNewConf(t *testing.T) {
	for read, asked := range map[time.Duration]time.Duration{0: 30 * time.Minute, 47 * time.Minute: 50 * time.Minute} {
		h := newHarness(t, false)
		h.command("add", "yamn4@mixmin.net", "yamn4")
		h.ticks(e2eStart, read)
		h.st.Update(func(st *store.State) error {
			st.Remailers["yamn4@mixmin.net"].NewConf = &store.Conf{LastUpdate: e2eStart}
			return nil
		})
		tick := h.cfg.Schedule.Tick
		from := (read + tick - 1).Truncate(tick)
		h.ticks(e2eStart.Add(from), 24*time.Hour-from)
		n, soon, ttl := 0, 0, 0
		for _, m := range h.mailer.take() {
			if bytes.Contains(m.Data, []byte("\nSubject: remailer-conf\n")) {
				n++
				msg, _ := mail.ReadMessage(bytes.NewReader(m.Data))
				if tok, err := h.d.minter.Verify(msg.Header.Get("From"), h.clock.Now()); err == nil && tok.Time.Equal(e2eStart.Add(asked)) {
					soon++
				}
			}
		}
		h.st.View(func(st *store.State) { ttl = st.Remailers["yamn4@mixmin.net"].TTL })
		if n != 2 || soon != 1 || ttl != store.DefaultTTL-1 {
			t.Errorf("reply read after %s: %d conf requests, %d after %s, TTL %d", read, n, soon, asked, ttl)
		}
		// Once, too, if the tick is over when the mail is out.
		h.st.Update(func(st *store.State) error {
			st.Remailers["yamn4@mixmin.net"].NewConf = &store.Conf{LastUpdate: e2eStart}
			return nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for i := range 24 {
			h.d.Requests(ctx, h.clock.Now().Add(time.Duration(i)*tick), nil, false)
		}
		n = 0
		for _, m := range h.mailer.take() {
			if bytes.Contains(m.Data, []byte("\nSubject: remailer-conf\n")) {
				n++
			}
		}
		if n == 0 || n > 2 { // the daily one may be due as well
			t.Errorf("tick over: %d conf requests", n)
		}
	}
}

// TestApproveNick: after an approved nick change the conf is asked for at
// once: without one the remailer isn't published.
func TestApproveNick(t *testing.T) {
	h := newHarness(t, false)
	h.command("add", "yamn4@mixmin.net", "yamn4")
	h.st.Update(func(st *store.State) error {
		st.Pending = []store.PendingChange{{Address: "yamn4@mixmin.net", Kind: store.PendingNickChange, Old: "yamn4", New: "mix4", Since: e2eStart}}
		return nil
	})
	out := h.command("approve", "yamn4@mixmin.net", "mix4")
	sent := h.mailer.take()
	if len(sent) != 2 || !bytes.Contains(sent[1].Data, []byte("\nSubject: remailer-conf\n")) {
		t.Errorf("%q, %d mails", out, len(sent))
	}
}

// TestClosePrivate: a private results directory of an earlier version is
// closed to other local users at the start; a group keeps its access.
func TestClosePrivate(t *testing.T) {
	h := newHarness(t, false)
	dir := h.cfg.Paths.PrivateResultsDir
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.Chmod(dir, 0o755)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.d.Run(ctx, nil)
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
}

// TestManySuggestions: a reply that lists hundreds of addresses, which can be
// sent again and again, takes a few lines in the log.
func TestManySuggestions(t *testing.T) {
	h := newHarness(t, false)
	h.command("add", "yamn4@mixmin.net", "yamn4")
	var body strings.Builder
	fmt.Fprint(&body, "Remailer-Type: Mixmaster 0.2.7\nSupported Formats:\n   Mixmaster\n\n$remailer{\"yamn4\"} = \"<yamn4@mixmin.net> v2\";\n\nSUPPORTED MIXMASTER (TYPE II) REMAILERS\n")
	for i := range 200 {
		fmt.Fprintf(&body, "n%d r%d@example.org %032x 4:0.2.7 M 2026-10-20 2026-11-03\n", i, i, i)
	}
	to, err := h.d.minter.Address(token.Token{Kind: token.KindConf, ID: 1, Time: h.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	h.deliver("From: yamn4@mixmin.net\nTo: " + to + "\nSubject: Remailer conf\n\n" + body.String())
	h.d.ScanMail(context.Background())
	n := 0
	h.st.View(func(st *store.State) { n = len(st.Prospective) })
	if l := strings.Count(h.log.String(), "decision=suggested"); n != 200 || l != maxLoggedErrors || !strings.Contains(h.log.String(), "more=195") {
		t.Errorf("%d suggestions, %d logged", n, l)
	}
}

// TestCommandBatch: with a relay that doesn't answer, the watchdog is fed
// after each queued command, and those not started when the daemon stops
// stay queued.
func TestCommandBatch(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	t.Setenv("NOTIFY_SOCKET", sock)
	h := newHarness(t, false)
	h.command("add", "yamn@virebent.art")
	h.mailer.block = true
	h.d.tickBudget = 50 * time.Millisecond
	queue := func() {
		for range 3 {
			if err := Spool(h.cfg.Paths.StateDir, Command{Verb: "getkeyconf"}, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	queue()
	h.d.Commands(context.Background(), h.clock.Now())
	fed := 0
	buf := make([]byte, 256)
	conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if string(buf[:n]) == "WATCHDOG=1" {
			fed++
		}
	}
	if fed != 3 {
		t.Errorf("watchdog fed %d times in 3 commands", fed)
	}

	queue()
	h.d.tickBudget = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	h.mailer.stop = cancel // SIGTERM during the first command
	h.d.Commands(ctx, h.clock.Now())
	if cmds, errs := ReadSpool(h.cfg.Paths.StateDir); len(cmds) != 2 || len(errs) != 0 {
		t.Errorf("queued after the stop: %d commands, want 2 (%v)", len(cmds), errs)
	}
}

// TestLegacyTokens: after import-echolot, replies on Echolot's MD5 tokens
// are accepted until the recorded time (§5.5).  The vector is from Perl's
// Digest::MD5 (internal/token tests).
func TestLegacyTokens(t *testing.T) {
	h := newHarness(t, false)
	os.WriteFile(filepath.Join(h.cfg.Paths.StateDir, "legacy_secret"),
		[]byte("0123456789abcdef0123456789abcdef\n"+time.Unix(1792560000+86400, 0).UTC().Format(time.RFC3339)+"\n"), 0o600)
	m, err := NewMinter(h.cfg, h.cfg.Paths.StateDir, h.st.Secret())
	if err != nil {
		t.Fatal(err)
	}
	addr := "pinger+key.12=1792560000=7f220fb7@pinger.example.org"
	if tok, err := m.Verify(addr, time.Unix(1792560000+3600, 0)); err != nil || !tok.Legacy || tok.ID != 12 {
		t.Errorf("legacy token: %+v %v", tok, err)
	}
	if _, err := m.Verify(addr, time.Unix(1792560000+2*86400, 0)); err == nil {
		t.Error("legacy token after its time")
	}
}

// TestTokenTimeClockBack: after the clock steps back by more than
// token.MaxFuture, new tokens start again from now; tokens counting on
// from the last one would be refused as from the future when the replies
// come, and the pings would count as lost.
func TestTokenTimeClockBack(t *testing.T) {
	h := newHarness(t, false)
	t0 := h.d.tokenTime(token.KindPing, 0)
	if t1 := h.d.tokenTime(token.KindPing, 0); !t1.Equal(t0.Add(time.Second)) {
		t.Errorf("same second: %v, want %v", t1, t0.Add(time.Second))
	}
	h.clock.Jump(-2 * time.Hour)
	tt := h.d.tokenTime(token.KindPing, 0)
	if !tt.Equal(h.clock.Now().Truncate(time.Second)) {
		t.Errorf("after the clock went back 2h: %v, want %v", tt, h.clock.Now())
	}
	addr, err := h.d.minter.Address(token.Token{Kind: token.KindPing, Time: tt})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.d.minter.Verify(addr, h.clock.Now().Add(time.Minute)); err != nil {
		t.Errorf("the reply a minute later: %v", err)
	}
	if !strings.Contains(h.log.String(), "the clock went back") {
		t.Error("no warning")
	}
}

// TestChainSectionsClockStepBack: after the clock steps back, broken
// chains are re-evaluated instead of staying frozen until the clock
// catches up to the old d.chainAt.
func TestChainSectionsClockStepBack(t *testing.T) {
	h := newHarness(t, false)
	t1 := e2eStart
	h.d.BuildStats(t1)
	if !h.d.chainAt.Equal(t1) {
		t.Fatalf("chainAt after first BuildStats = %v, want %v", h.d.chainAt, t1)
	}
	t2 := t1.Add(-6 * time.Hour)
	h.d.BuildStats(t2)
	if !h.d.chainAt.Equal(t2) {
		t.Errorf("chainAt after backward clock step = %v, want %v", h.d.chainAt, t2)
	}
}

// TestLogResultsBounded: a reply of thousands of bad keys logs a few lines.
func TestLogResultsBounded(t *testing.T) {
	h := newHarness(t, true)
	h.log.Reset()
	var res []keys.Result
	for range 3000 {
		res = append(res, keys.Result{Address: "yamn@mixmin.net", KeyID: "00", Decision: keys.Rejected, Reason: "expired"})
	}
	res = append(res, keys.Result{Address: "yamn@mixmin.net", KeyID: "01", Decision: keys.Rotation, Reason: "the good one"})
	h.d.logResults(res)
	log := h.log.String()
	if n := strings.Count(log, "key policy"); n != maxLoggedErrors+2 || !strings.Contains(log, "more=2995") || !strings.Contains(log, "the good one") {
		t.Errorf("%d lines:\n%.2000s", n, log)
	}
}
