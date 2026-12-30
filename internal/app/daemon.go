package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-while/go-echolot/internal/chain"
	"github.com/go-while/go-echolot/internal/config"
	"github.com/go-while/go-echolot/internal/health"
	"github.com/go-while/go-echolot/internal/keys"
	"github.com/go-while/go-echolot/internal/mailin"
	"github.com/go-while/go-echolot/internal/mailout"
	"github.com/go-while/go-echolot/internal/output"
	"github.com/go-while/go-echolot/internal/peerhttp"
	"github.com/go-while/go-echolot/internal/pinger"
	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/sched"
	"github.com/go-while/go-echolot/internal/sdnotify"
	"github.com/go-while/go-echolot/internal/store"
	"github.com/go-while/go-echolot/internal/store/echolotimport"
	"github.com/go-while/go-echolot/internal/token"
)

// Job names.
const (
	jobTick     = "tick"     // requests and pings, every schedule.tick
	jobStats    = "stats"    // mlist2.txt and mlist.txt, every schedule.stats_interval
	jobMail     = "mail"     // Maildir scan, every minute
	jobPubring  = "pubring"  // keyrings, debounced after a key change
	jobPubCheck = "pubcheck" // keyrings, every schedule.pubring_check_interval
	jobDaily    = "daily"    // expiry and pruning
	jobCommands = "commands" // the command spool, every 10 s and on SIGHUP
)

const (
	mailInterval     = time.Minute
	commandsInterval = 10 * time.Second
	commandsDelay    = time.Second // after a SIGHUP
	keyringMetaTTL   = time.Hour   // .meta Expires of the keyrings (design §7.2)
	pingRetention    = 12 * 24 * time.Hour
	maxLoggedErrors  = 5 // per reply: a reply is attacker-controlled text
)

// bounded cuts s for the log and the status, and replaces what isn't
// printable: it may hold text of a remailer or a peer, and the status is
// shown in terminals.
func bounded(s string) string {
	const n = 200
	more := ""
	if len(s) > n {
		s, more = s[:n], "..."
	}
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s) + more
}

// Daemon is the running pinger: `go-echolot run`.
type Daemon struct {
	Version string // shown on the HTML pages

	cfg      *config.Config
	st       *store.Store
	minter   *token.Minter
	mailer   mailout.Mailer
	log      *slog.Logger
	clock    sched.Clock
	loop     *sched.Loop
	scanner  *mailin.Scanner
	schedKey [32]byte
	encoder  pinger.Encoder
	macKey   [32]byte // ping MAC (§6.3)
	boxKey   [32]byte // ping secretbox

	tokMu   sync.Mutex
	lastTok map[string]int64 // kind.id -> last token time minted, unix

	tickBudget time.Duration // how long a request tick may take: schedule.tick

	chainRes chain.Result // the last evaluation of the chains (§8.2)
	chainAt  time.Time    // when it was made; zero: not yet
	chainFor []string     // the nicks that were listed then

	signer *signer // nil: signing is off (§9.5)

	health     healthState    // for the checks (§10.2)
	notifier   mailout.Mailer // health mails: not counted as sends
	httpClient *http.Client   // the peers' files
}

// NewDaemon returns the daemon for cfg on the open store st.  mailer sends
// the requests (already rate-limited by the caller).  clock may be nil.
func NewDaemon(cfg *config.Config, st *store.Store, mailer mailout.Mailer, log *slog.Logger, clock sched.Clock) (*Daemon, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if clock == nil {
		clock = sched.RealClock()
	}
	m, err := NewMinter(cfg, st.Dir(), st.Secret())
	if err != nil {
		return nil, err
	}
	d := &Daemon{
		cfg: cfg, st: st, minter: m, log: log, clock: clock,
		loop:     sched.New(clock, log),
		schedKey: token.DeriveKey(st.Secret(), token.PurposeSched),
		lastTok:  map[string]int64{},

		tickBudget: cfg.Schedule.Tick,
		macKey:     token.DeriveKey(st.Secret(), token.PurposePingMAC),
		boxKey:     token.DeriveKey(st.Secret(), token.PurposePingBox),
		encoder: &pinger.YamnEncoder{Binary: cfg.Yamn.Binary, Timeout: cfg.Yamn.Timeout,
			Sender: cfg.Pinger.Address, Log: log},
	}
	d.health.started = clock.Now()
	d.notifier = mailer
	d.mailer = countingMailer{m: mailer, w: &d.health.sends, now: clock.Now}
	d.httpClient = peerhttp.Client(peerTimeout)
	if d.signer, err = newSigner(cfg, st, log); err != nil {
		return nil, err
	}
	d.scanner = &mailin.Scanner{
		Maildir:   cfg.Paths.Maildir,
		ErrorsDir: filepath.Join(cfg.Paths.StateDir, "mail-errors"),
		Minter:    m,
		Handler:   d,
		Log:       log,
		Now:       clock.Now,
		// Retry transient failures (a full disk, say) for a day, not 60
		// scans: the scan runs every minute.
		MaxTries: int(mailin.DefaultRetryFor/mailInterval) + 1,
		RetryFor: mailin.DefaultRetryFor,
	}
	return d, nil
}

// NewMinter returns the reply token minter for cfg and the store's secret.
// After import-echolot, Echolot's MD5 tokens are accepted on request
// replies until the time import-echolot recorded, or
// compat.legacy_md5_tokens_until if that is set (§5.5).
func NewMinter(cfg *config.Config, stateDir string, secret []byte) (*token.Minter, error) {
	legacy, until, err := echolotimport.ReadLegacy(stateDir)
	if err != nil {
		return nil, err
	}
	if !cfg.Compat.LegacyMD5TokensUntil.IsZero() {
		until = cfg.Compat.LegacyMD5TokensUntil
	}
	return token.New(token.Config{
		Secret:       secret,
		Address:      cfg.Pinger.Address,
		Delimiter:    cfg.Pinger.RecipientDelimiter,
		LegacySecret: legacy,
		LegacyUntil:  until,
	})
}

// Run runs the jobs until ctx is cancelled.  hup delivers SIGHUPs: each
// one runs the command spool soon.  The caller must handle SIGHUP before
// opening the store; Run then marks the lock as the daemon's, so CLI
// commands spool for it and signal it.
func (d *Daemon) Run(ctx context.Context, hup <-chan os.Signal) error {
	if err := d.st.MarkDaemon(); err != nil {
		return err
	}
	s := d.cfg.Schedule
	d.loop.Every(jobTick, s.Tick, d.Tick)
	d.loop.Every(jobStats, s.StatsInterval, func(_ context.Context, at time.Time) { d.BuildStats(at) })
	d.loop.Every(jobMail, mailInterval, func(ctx context.Context, _ time.Time) { d.ScanMail(ctx) })
	d.loop.Every(jobPubCheck, s.PubringCheckInterval, func(ctx context.Context, at time.Time) { d.BuildKeys(at) })
	d.loop.Debounced(jobPubring, s.PubringDebounce, func(ctx context.Context, at time.Time) { d.BuildKeys(at) })
	d.loop.Every(jobDaily, 24*time.Hour, func(ctx context.Context, at time.Time) { d.Daily(at) })
	d.loop.Every(jobCommands, commandsInterval, func(ctx context.Context, at time.Time) { d.Commands(ctx, at) })
	d.loop.Debounced("hup", commandsDelay, func(ctx context.Context, at time.Time) {
		d.warnDailyStatus()
		d.Commands(ctx, at)
	})
	d.loop.Every(jobHealth, s.Tick, func(ctx context.Context, _ time.Time) { d.Health(ctx, d.clock.Now()) })
	d.loop.Every(jobHourly, health.PeerInterval, d.Hourly)
	d.loop.Debounced(jobHourlyNow, hourlyDelay, d.Hourly)
	// The watchdog is fed whenever a job completes: the loop runs every
	// job in one goroutine, so a stuck job starves it and systemd
	// restarts the daemon.  A request tick is limited to one tick
	// (Requests), so WatchdogSec must be well over twice schedule.tick.
	d.loop.OnTick(func(string, time.Time) { sdnotify.Notify(sdnotify.Watchdog) })
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				d.loop.Trigger("hup")
			}
		}
	}()
	d.markStart(d.clock.Now())
	d.warnDailyStatus()
	d.closePrivate()
	// pinger.pub at once, and the keyrings a pubring_debounce after the
	// start instead of at the next pubring_check_interval, so a new
	// pinger's files are there within minutes.
	if err := d.signer.writePingerKey(d.cfg.Paths.ResultsDir); err != nil {
		d.log.Error("pinger.pub not written", "err", err)
	}
	d.loop.Trigger(jobPubring)
	d.SelfTest(ctx, d.clock.Now())
	if len(d.cfg.Peers) > 0 {
		d.loop.Trigger(jobHourlyNow) // the peers' first fetch, not at the next full hour
	}
	sdnotify.Notify(sdnotify.Ready)
	d.log.Info("go-echolot running", "state_dir", d.cfg.Paths.StateDir)
	err := d.loop.Run(ctx)
	sdnotify.Notify(sdnotify.Stopping)
	return err
}

// closePrivate takes the private results directory away from other local
// users: earlier versions made it 0755.
func (d *Daemon) closePrivate() {
	dir := d.cfg.Paths.PrivateResultsDir
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm()&0o007 == 0 {
		return
	}
	if err := os.Chmod(dir, fi.Mode().Perm()&^0o007); err != nil {
		d.log.Warn("other local users can read the private results", "dir", dir, "err", err)
		return
	}
	d.log.Info("private results closed to other local users", "dir", dir)
}

// Tick runs one scheduler tick: the requests, then the pings due at.
// What's left after one tick waits for its next slot, so slow or
// tarpitting remailers can't hold the job loop (and the watchdog).
func (d *Daemon) Tick(ctx context.Context, at time.Time) {
	ctx, cancel := context.WithTimeout(ctx, d.tickBudget)
	defer cancel()
	d.Requests(ctx, at, nil, false)
	if ctx.Err() == nil {
		d.Pings(ctx, at, nil, false)
	}
	if ctx.Err() == nil {
		d.ChainPings(ctx, at, nil, false)
	}
}

// unmatched logs and counts the addresses of only, as the operator typed
// them, that queued nothing: no such remailer, or nothing to send it.
func (d *Daemon) unmatched(msg string, only, queued []string) (n int) {
	for _, a := range only {
		if !slices.ContainsFunc(queued, func(q string) bool { return keys.SameAddress(a, q) }) {
			d.log.Warn(msg, "address", a)
			n++
		}
	}
	return n
}

// Requests sends the requests due at the tick at (design §6.2, §8.3).
// With only set, it sends key and conf requests now to those addresses
// (or all with fetch on when only is empty and now is true): getkeyconf.
// It returns how many were not sent or refused, counting the addresses
// of only that matched nothing to send.
func (d *Daemon) Requests(ctx context.Context, at time.Time, only []string, now bool) (failed int) {
	type req struct {
		id    int
		addr  string
		kind  token.Kind
		extra bool // not on the kind's own schedule
	}
	var due []req
	s := d.cfg.Schedule
	d.st.View(func(st *store.State) {
		for _, addr := range slices.Sorted(maps.Keys(st.Remailers)) {
			r := st.Remailers[addr]
			if !r.Fetch || len(only) > 0 && !slices.ContainsFunc(only, func(a string) bool { return keys.SameAddress(a, addr) }) {
				continue
			}
			if now {
				for _, k := range []token.Kind{token.KindKey, token.KindConf} {
					due = append(due, req{r.ID, addr, k, false})
				}
				continue
			}
			var kinds []token.Kind
			var periods []time.Duration
			switch r.Status {
			case store.StatusActive:
				kinds = []token.Kind{token.KindKey, token.KindConf, token.KindHelp, token.KindAdminkey}
				periods = []time.Duration{s.KeyRequestInterval, s.ConfRequestInterval, s.HelpRequestInterval, s.AdminkeyRequestInterval}
			case store.StatusTTLTimeout: // weekly resurrection checks (§6.2)
				kinds = []token.Kind{token.KindKey, token.KindConf}
				periods = []time.Duration{7 * 24 * time.Hour, 7 * 24 * time.Hour}
			}
			for i, k := range kinds {
				if sched.Due(d.schedKey, addr+"|"+string(k), at, periods[i], s.Tick) {
					due = append(due, req{r.ID, addr, k, false})
				}
			}
			// A conf with other options counts once a second one says the
			// same (§9.2): ask again as soon as that one can count, but at
			// most once per ConfRequestInterval, whatever comes back.
			if n := r.NewConf; n != nil && r.Status == store.StatusActive && !at.Before(n.LastUpdate.Add(keys.SightingGap)) &&
				!at.Before(r.ConfAsked.Add(s.ConfRequestInterval)) {
				due = append(due, req{r.ID, addr, token.KindConf, true})
			}
		}
	})
	if now {
		var queued []string
		for _, q := range due {
			queued = append(queued, q.addr)
		}
		failed = d.unmatched("getkeyconf: not a remailer with fetch on", only, queued)
	}
	for i, q := range due {
		if q.extra && !d.confAsked(q.id, at) {
			continue // it would be asked again at every tick
		}
		err := d.sendRequest(ctx, q.id, q.addr, q.kind) // if it fails, the daily request asks again
		if ctx.Err() != nil {
			left := len(due) - i
			if err == nil {
				left-- // this one went out
			}
			d.log.Warn("tick over: requests left for their next slot", "remailer", q.addr, "kind", q.kind, "left", left)
			return failed + left
		}
		switch {
		case errors.Is(err, mailout.ErrRateLimited):
			d.log.Warn("mail.max_per_hour reached: requests left for their next slot", "left", len(due)-i)
			return failed + len(due) - i
		case mailout.IsPermanent(err):
			// The remailer's side refused it: like a bounce, it counts
			// as a request without a reply (Y-41: no retrying for days).
			d.log.Warn("request refused", "remailer", q.addr, "kind", q.kind, "err", err)
			failed++
		case err != nil:
			d.log.Warn("request not sent", "remailer", q.addr, "kind", q.kind, "err", err)
			failed++
			continue // our failure, not the remailer's: no TTL change
		default:
			d.log.Debug("request sent", "remailer", q.addr, "kind", q.kind)
		}
		if q.kind != token.KindConf || now || q.extra {
			continue // TTLs count scheduled conf requests only
		}
		if _, silent := d.silence(at); silent {
			continue // most likely our own mail
		}
		err = d.st.Update(func(st *store.State) error {
			if r := st.RemailerByID(q.id); r != nil {
				changed := false
				if r.Status == store.StatusTTLTimeout {
					changed = keys.DecreaseResurrectionTTL(r)
				} else {
					changed = keys.DecreaseTTL(r)
				}
				if changed {
					d.log.Warn("remailer state changed", "remailer", r.Address, "status", r.Status)
				}
			}
			return nil
		})
		if err != nil {
			d.log.Error("TTL not saved", "remailer", q.addr, "err", err)
		}
	}
	return failed
}

// confAsked records that remailer id is asked for a second conf like NewConf,
// and reports whether it could.
func (d *Daemon) confAsked(id int, at time.Time) bool {
	err := d.st.Update(func(st *store.State) error {
		if r := st.RemailerByID(id); r != nil {
			r.ConfAsked = at.UTC()
		}
		return nil
	})
	if err != nil {
		d.log.Error("extra conf request not recorded, so not sent", "id", id, "err", err)
	}
	return err == nil
}

// tokenTime returns the time for a new token of kind for remailer id:
// now, but later than the last one, so no token address is used twice
// (yamn answers each address once a day, §9.4), unless the clock goes
// back by more than token.MaxFuture/2.  Then it starts again from now,
// as a restart does, and a token from before the step can come again:
// yamn may then not answer such a request that day, and it is sent again
// later.  Pings are matched by their journal id, not the token alone.
func (d *Daemon) tokenTime(kind token.Kind, id int) time.Time {
	d.tokMu.Lock()
	defer d.tokMu.Unlock()
	k := fmt.Sprintf("%s.%d", kind, id)
	now := d.clock.Now().Unix()
	t := max(now, d.lastTok[k]+1)
	// After the clock went back, start again from now, as a restart does:
	// a token too far ahead would be refused as from the future when its
	// reply comes (token.MaxFuture), and the ping would count as lost.
	if time.Duration(t-now)*time.Second > token.MaxFuture/2 {
		d.log.Warn("the clock went back: token times start again from now", "kind", kind, "ahead", time.Duration(t-now)*time.Second)
		t = now
	}
	d.lastTok[k] = t
	return time.Unix(t, 0).UTC()
}

// sendRequest sends one remailer-<kind> request, from a new token address
// (never reused: yamn answers each address once a day, §9.4) with a VERP
// bounce address as the envelope sender.
func (d *Daemon) sendRequest(ctx context.Context, id int, addr string, kind token.Kind) error {
	now := d.tokenTime(kind, id)
	from, err := d.minter.Address(token.Token{Kind: kind, ID: id, Time: now})
	if err != nil {
		return err
	}
	envelope := d.cfg.Pinger.Address
	if d.cfg.Pinger.RecipientDelimiter != "" {
		if envelope, err = d.minter.Address(token.Token{Kind: token.KindBounce, ID: id, Time: d.tokenTime(token.KindBounce, id)}); err != nil {
			return err
		}
	}
	_, domain, _ := strings.Cut(d.cfg.Pinger.Address, "@")
	body := mailout.RequestText(addr, d.cfg.Pinger.OperatorAddress)
	data, err := mailout.ComposeRequest(from, addr, "remailer-"+string(kind), body, now, domain)
	if err != nil {
		return err
	}
	return d.mailer.Send(ctx, mailout.Mail{EnvelopeFrom: envelope, Rcpt: []string{addr}, Data: data})
}

// ScanMail processes the replies in the Maildir.
func (d *Daemon) ScanMail(ctx context.Context) {
	res, err := d.scanner.Scan(ctx)
	if err != nil {
		d.log.Error("mailbox scan", "err", err)
		return
	}
	d.health.scanned(d.clock.Now(), res.Left)
	if res.Handled+res.Rejected+res.Pending+res.Left > 0 {
		d.log.Info("mailbox scanned", "handled", res.Handled, "rejected", res.Rejected, "pending", res.Pending, "left", res.Left)
	}
}

// Handle handles one reply with a valid token (mailin.Handler).  Errors
// that more tries won't fix are permanent: the mail goes to mail-errors.
func (d *Daemon) Handle(ctx context.Context, tok token.Token, m *mailin.Message) error {
	now := d.clock.Now()
	switch tok.Kind {
	case token.KindPing:
		return d.receivePing(tok, m)
	case token.KindChainping:
		return d.receiveChainPing(tok, m)
	case token.KindBounce:
		var addr string
		d.st.View(func(st *store.State) {
			if r := st.RemailerByID(tok.ID); r != nil {
				addr = r.Address
			}
		})
		d.log.Warn("bounce", "remailer", addr, "id", tok.ID, "sent", tok.Time.Format(time.RFC3339))
		if addr != "" {
			at := m.Delivered
			if at.IsZero() || at.After(now) {
				at = now
			}
			if err := d.recordBounce(addr, at); err != nil {
				return err // transient: try again next scan
			}
		}
		// Kept in mail-errors for the operator (§9.4), not processed.
		return mailin.Permanent(fmt.Errorf("bounce for remailer id %d (%s)", tok.ID, addr))
	}
	body, err := replies.Body(m.Header, m.Body)
	if err != nil {
		return mailin.Permanent(err)
	}
	var known bool
	d.st.View(func(st *store.State) { known = st.RemailerByID(tok.ID) != nil })
	if !known {
		return mailin.Permanent(fmt.Errorf("reply for remailer id %d, which isn't known", tok.ID))
	}
	if err := SaveThesaurus(d.cfg.Paths.StateDir, tok.ID, tok.Kind, body, tok.Time); err != nil {
		return err // transient: try again next scan
	}
	if replies.IsNotARemailer(body) {
		return d.st.Update(func(st *store.State) error {
			if r := st.RemailerByID(tok.ID); r != nil {
				if why := keys.NotARemailer(r, tok.Time, now); why != "" {
					d.log.Warn("\"not a remailer\" reply ignored", "remailer", r.Address, "reason", why)
					return nil
				}
				d.log.Warn("remailer says it is not a remailer; requests and pings stopped", "remailer", r.Address)
			}
			return nil
		})
	}
	var results []keys.Result
	switch tok.Kind {
	case token.KindKey:
		kr := replies.ParseKey(body)
		for i, e := range kr.Errors {
			if i == maxLoggedErrors {
				d.log.Info("key reply: more keys skipped", "id", tok.ID, "more", len(kr.Errors)-i)
				break
			}
			d.log.Info("key reply: skipped a key", "id", tok.ID, "err", bounded(e.Error()))
		}
		err = d.st.Update(func(st *store.State) error {
			if r := st.RemailerByID(tok.ID); r != nil {
				results = keys.ApplyKeyReply(st, r, kr.Keys, tok.Time, m.Delivered, now, d.cfg.Keys)
			}
			return nil
		})
	case token.KindConf:
		conf, perr := replies.ParseConf(body)
		if perr != nil {
			return mailin.Permanent(perr)
		}
		err = d.st.Update(func(st *store.State) error {
			if r := st.RemailerByID(tok.ID); r != nil {
				results = keys.ApplyConfReply(st, r, conf, tok.Time, m.Delivered, now, d.cfg.Keys)
			}
			return nil
		})
	default: // help, adminkey: the thesaurus is all
		return nil
	}
	if err != nil {
		return err
	}
	d.logResults(results)
	return nil
}

// logResults logs key policy decisions, at most maxLoggedErrors of the bad
// ones and of the suggestions, and rebuilds the keyrings after one that can
// change them.
func (d *Daemon) logResults(results []keys.Result) {
	rebuild, bad, suggested := false, 0, 0
	for _, r := range results {
		lvl := slog.LevelInfo
		switch r.Decision {
		case keys.Seen, keys.Ignored:
			lvl = slog.LevelDebug
		case keys.Quarantined, keys.Rejected:
			if bad++; bad > maxLoggedErrors {
				continue
			}
			lvl = slog.LevelWarn
		case keys.Suggested:
			if suggested++; suggested > maxLoggedErrors {
				continue
			}
		}
		d.log.Log(context.Background(), lvl, "key policy", "remailer", r.Address, "keyid", r.KeyID, "decision", r.Decision, "reason", r.Reason)
		switch r.Decision {
		case keys.Accepted, keys.Rotation, keys.Applied, keys.Expired, keys.Seen:
			rebuild = true
		}
	}
	if bad > maxLoggedErrors {
		d.log.Warn("key policy: more keys rejected or quarantined", "more", bad-maxLoggedErrors)
	}
	if suggested > maxLoggedErrors {
		d.log.Info("key policy: more addresses suggested", "more", suggested-maxLoggedErrors)
	}
	if rebuild {
		d.loop.Trigger(jobPubring)
	}
}

// BuildKeys applies the pending changes whose time has come and writes
// the public and private keyrings (design §7.1).  It returns how many
// writes failed.
func (d *Daemon) BuildKeys(at time.Time) (failed int) {
	var results []keys.Result
	if err := d.st.Update(func(st *store.State) error {
		results = keys.ResolvePending(st, at, d.cfg.Keys)
		return nil
	}); err != nil {
		d.log.Error("pending changes", "err", err)
		failed++
	}
	for _, r := range results {
		d.log.Info("key policy", "remailer", r.Address, "keyid", r.KeyID, "decision", r.Decision, "reason", r.Reason)
	}
	var public, private []replies.ParsedKey
	d.st.View(func(st *store.State) { public, private = output.Keyrings(st, at, d.cfg.Keys.RequireProof) })
	// Only the public files are signed: clients fetch those.
	for _, w := range []struct {
		dir  string
		perm os.FileMode // if it doesn't exist yet
		ks   []replies.ParsedKey
		sign output.SignFunc
	}{{d.cfg.Paths.ResultsDir, 0o755, public, d.signer.sign(at)}, {d.cfg.Paths.PrivateResultsDir, 0o700, private, nil}} {
		if err := os.MkdirAll(w.dir, w.perm); err != nil {
			d.log.Error("keyring", "dir", w.dir, "err", err)
			failed++
			continue
		}
		changed, err := output.WriteKeyrings(w.dir, w.ks, at, d.cfg.Compat.MetaFiles, keyringMetaTTL, w.sign)
		if err != nil {
			d.log.Error("keyring not written or not signed", "dir", w.dir, "err", err)
			failed++
		}
		if changed {
			d.log.Info("keyring written", "dir", w.dir, "keys", len(w.ks))
		}
	}
	if err := d.signer.writePingerKey(d.cfg.Paths.ResultsDir); err != nil {
		d.log.Error("pinger.pub not written", "err", err)
		failed++
	}
	return failed
}

// Daily expires keys, confs, suggestions and pending changes, and prunes
// the old files (design §5.1).
func (d *Daemon) Daily(at time.Time) {
	_, silent := d.silence(at)
	var results []keys.Result
	var ids map[int]bool
	if err := d.st.Update(func(st *store.State) error {
		if !silent { // it needs the keys that answered last, however old
			results = keys.Expire(st, at, d.cfg.Keys)
		}
		expireFromlines(st, at)
		ids = map[int]bool{}
		for _, r := range st.Remailers {
			ids[r.ID] = true
		}
		return nil
	}); err != nil {
		d.log.Error("expiry", "err", err)
	}
	d.logResults(results)
	if err := d.st.Compact(at.Add(-pingRetention)); err != nil {
		d.log.Error("ping journal compaction", "err", err)
	}
	if err := d.st.CompactChains(at.Add(-chain.Expire)); err != nil {
		d.log.Error("chain ping journal compaction", "err", err)
	}
	if n, err := mailin.PruneErrors(d.scanner.ErrorsDir, at, mailin.ErrorRetention); err != nil {
		d.log.Error("mail-errors", "err", err)
	} else if n > 0 {
		d.log.Info("old mail errors removed", "files", n)
	}
	if _, err := PruneThesaurus(d.cfg.Paths.StateDir, at, func(id int) bool { return ids[id] }); err != nil {
		d.log.Error("thesaurus", "err", err)
	}
}

// Commands runs the spooled commands.  Those it hasn't started when the
// daemon stops stay in the spool for the next start.
func (d *Daemon) Commands(ctx context.Context, at time.Time) {
	cmds, errs := ReadSpool(d.cfg.Paths.StateDir)
	for _, err := range errs {
		d.log.Warn("command spool", "err", err)
	}
	for _, c := range cmds {
		if ctx.Err() != nil {
			return
		}
		if err := c.Start(); err != nil { // at most once, even after a crash
			d.log.Error("command spool", "err", err)
			continue
		}
		d.Command(ctx, c.Command, at)
		// Each command may take a tick, so several would outlast the watchdog.
		sdnotify.Notify(sdnotify.Watchdog)
		if err := c.Done(); err != nil {
			d.log.Error("command spool", "err", err)
		}
	}
}

// done is what a job command tells the operator: what, or an error line
// when failed things failed (the log says which and why).
func done(what string, failed int) []string {
	if failed > 0 {
		return []string{fmt.Sprintf("error: %d failed (see the log); not all %s", failed, what)}
	}
	return []string{what}
}

// Command runs one operator command in the daemon and returns what to
// tell the operator; a line starting with "error: " means it failed.
func (d *Daemon) Command(ctx context.Context, c Command, at time.Time) []string {
	var out []string
	// Manual sends get a tick's budget too: they run in the job loop.
	ctx, cancel := context.WithTimeout(ctx, d.tickBudget)
	defer cancel()
	switch c.Verb {
	case "getkeyconf":
		out = done("requests sent", d.Requests(ctx, at, c.Args, true))
	case "buildkeys":
		out = done("keyrings built", d.BuildKeys(at))
	case "sendpings":
		out = done("pings sent", d.Pings(ctx, at, c.Args, true))
	case "sendchainpings":
		out = done("chain pings sent", d.ChainPings(ctx, at, c.Args, true))
	case "buildstats":
		out = done("stats written", d.BuildStats(at))
	default:
		err := d.st.Update(func(st *store.State) error {
			var err error
			out, err = Apply(st, c, at)
			return err
		})
		if err != nil {
			d.log.Warn("command failed", "command", c.String(), "err", err)
			return []string{"error: " + err.Error()}
		}
		if c.Verb == "approve" {
			// A new nick needs a new conf, or the remailer isn't published.
			d.Requests(ctx, at, c.Args[:1], true)
		}
		d.loop.Trigger(jobPubring)
	}
	d.log.Info("command", "command", c.String(), "result", strings.Join(out, "; "))
	return out
}
