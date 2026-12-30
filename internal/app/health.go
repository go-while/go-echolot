package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-while/go-echolot/internal/config"
	"github.com/go-while/go-echolot/internal/fileutil"
	"github.com/go-while/go-echolot/internal/health"
	"github.com/go-while/go-echolot/internal/keys"
	"github.com/go-while/go-echolot/internal/mailout"
	"github.com/go-while/go-echolot/internal/output"
	"github.com/go-while/go-echolot/internal/pinger"
	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/store"
)

// Health and staleness self-monitoring (design §10.2).

// The status files in the results directory, rewritten every tick.
const (
	StatusJSON = "status.json"
	StatusText = "status.txt"
)

const (
	peerTimeout  = 30 * time.Second // one fetch of a peer's file
	maxPeerFile  = 2 << 20          // bytes; a pubring.mix of 100 keys is about 60 KiB
	maxPeerKeys  = 20               // key disagreements kept per peer
	jobHealth    = "health"         // the checks, every schedule.tick
	jobHourly    = "hourly"         // peers and the yamn self-test
	jobHourlyNow = "hourly-now"     // the same, once soon after the start
	hourlyDelay  = time.Minute
	notifyTime   = time.Minute      // to send one health mail
	notifyRetry  = 30 * time.Minute // after a health mail failed
)

// healthState is what the checks need from the running daemon.
type healthState struct {
	mu          sync.Mutex
	started     time.Time
	lastScan    time.Time // the last good mailbox scan
	behind      time.Time // since when every scan has left mail for the next one; zero: the last one didn't
	selfTestErr error
	selfTestRan time.Time
	sends       health.Window

	// notified is the last mail per check: loaded from state.json at the
	// first mail, then kept here, so a state.json that can't be written
	// (a full disk) doesn't make every tick mail again.
	notified    map[string]health.Notice
	notifyAfter time.Time // no mail before this: the last one failed

	// dailySent is when the last daily status mail went out: loaded
	// from state.json at the first check, then kept here, like notified.
	dailySent   time.Time
	dailyLoaded bool
	dailyAfter  time.Time // no daily mail before this: the last one failed
}

func (h *healthState) scanned(at time.Time, left int) {
	h.mu.Lock()
	h.lastScan = at
	switch {
	case left == 0:
		h.behind = time.Time{}
	case h.behind.IsZero():
		h.behind = at
	}
	h.mu.Unlock()
}

func (h *healthState) selfTested(at time.Time, err error) {
	h.mu.Lock()
	h.selfTestRan, h.selfTestErr = at, err
	h.mu.Unlock()
}

// hungSend is how long a send that the end of the tick cut off must have
// run to count as failed.  Every send takes seconds, so the mail path hangs,
// and without the count no check would show that nothing goes out.
const hungSend = 30 * time.Second

// countingMailer counts the sends and their failures for the health
// check, and the mails the rate fuse held back.  Mail that wasn't
// attempted doesn't count: a .onion recipient without mail.tor_socks, a
// mail that failed the checks, a send cut off soon after it began.
type countingMailer struct {
	m   mailout.Mailer
	w   *health.Window
	now func() time.Time
}

func (c countingMailer) Send(ctx context.Context, m mailout.Mail) error {
	start := c.now()
	err := c.m.Send(ctx, m)
	cutOff := err != nil && ctx.Err() != nil && (c.now().Sub(start) < hungSend || errors.Is(ctx.Err(), context.Canceled))
	switch {
	case errors.Is(err, mailout.ErrRateLimited):
		c.w.Limited(c.now())
	case errors.Is(err, mailout.ErrOnionWithoutTor) || errors.Is(err, mailout.ErrInvalid) || cutOff:
	default:
		c.w.Add(c.now(), err != nil)
	}
	return err
}

// SelfTest runs the yamn self-test, logs a failure and keeps the result
// for the health check.
func (d *Daemon) SelfTest(ctx context.Context, at time.Time) error {
	err := pinger.SelfTest(ctx, d.encoder, at)
	d.health.selfTested(at, err)
	if err != nil {
		d.log.Error("yamn self-test failed: no pings can be sent", "binary", d.cfg.Yamn.Binary, "err", err)
	}
	return err
}

// Hourly fetches the peers' files and runs the yamn self-test again.
func (d *Daemon) Hourly(ctx context.Context, at time.Time) {
	d.CheckPeers(ctx, at)
	d.SelfTest(ctx, at)
}

// Health runs the checks at now, writes status.json and status.txt, and
// mails the operator about changes.
func (d *Daemon) Health(ctx context.Context, now time.Time) *health.Report {
	r := health.NewReport(d.cfg.Pinger.Sitename, d.Version, now, d.HealthChecks(now))
	if err := writeStatus(d.cfg.Paths.ResultsDir, r); err != nil {
		d.log.Error("status files not written", "err", err)
	}
	d.notify(ctx, r, now)
	d.dailyStatus(ctx, r, now)
	return r
}

// resumeAfter is longer than any two pings are apart (ping_interval <= 12h).
const resumeAfter = 24 * time.Hour

// markStart sets the time from which the pings sent before it count,
// at the start of run: now, unless no reply came since the last start.
// So a daemon that restarts again and again still sees replies missing.
// A pause of more than resumeAfter, in which no ping was sent, is remembered:
// the remailers' answers and confs don't age in it (§8.4).
func (d *Daemon) markStart(now time.Time) {
	lastReply, _ := d.st.ReplyStatus()
	last := d.st.LastPing()
	paused := !last.IsZero() && now.Sub(last) > resumeAfter
	err := d.st.Update(func(st *store.State) error {
		hs := st.HealthState()
		if hs.ReplyClock.IsZero() || lastReply.After(hs.ReplyClock) || hs.ReplyClock.After(now) {
			hs.ReplyClock = now.UTC()
		}
		if paused {
			for _, r := range st.Remailers {
				r.Pauses.Add(last, now)
			}
		}
		return nil
	})
	if err != nil {
		d.log.Error("start time not saved", "err", err)
	} else if paused {
		d.log.Info("no ping was sent for long: answers and confs don't age in that time", "since", last)
	}
}

func writeStatus(dir string, r *health.Report) error {
	js, err := r.JSON()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := fileutil.WriteAtomic(filepath.Join(dir, StatusJSON), js, 0o644); err != nil {
		return err
	}
	return fileutil.WriteAtomic(filepath.Join(dir, StatusText), r.Text(), 0o644)
}

// silence reports whether no ping of any remailer has come back for so long that
// it is most likely our own mail that doesn't work, and when the last one did.
// At least two must have answered in the last day before that, or be pingable
// if none ever did.  Unlike in replies, a restart changes nothing, nor that no
// ping can be sent or that the keys end meanwhile.
func (d *Daemon) silence(now time.Time) (last time.Time, silent bool) {
	last, waiting := d.st.ReplyStatus()
	n := 0
	d.st.View(func(st *store.State) {
		for _, r := range st.Remailers { // the journal forgets the reply after pingRetention
			if t, _ := keys.AnsweredBefore(r, now); t.After(last) {
				last = t
			}
		}
		for _, r := range st.Remailers {
			_, ok := keys.AnsweredBefore(r, last)
			if last.IsZero() {
				ok = len(keys.Pingable(r, now, d.cfg.Keys.Retention)) > 0
			}
			if ok && r.PingIt && r.Status != store.StatusDead && r.Status != store.StatusDisabled && r.Status != store.StatusNotARemailer {
				n++
			}
		}
	})
	warn, crit := health.RepliesThresholds(d.cfg.Schedule.PingInterval)
	return last, n >= health.MinPingable &&
		(!waiting.IsZero() && now.Sub(waiting) > warn || !last.IsZero() && now.Sub(last) > crit)
}

// markSilence is silence, and remembers the time since the last reply as a
// pause (§8.4).
func (d *Daemon) markSilence(now time.Time) (last time.Time, silent bool) {
	if last, silent = d.silence(now); silent && !last.IsZero() {
		if err := d.st.Update(func(st *store.State) error {
			for _, r := range st.Remailers {
				r.Pauses.Add(last, now)
			}
			return nil
		}); err != nil {
			d.log.Error("pause not saved", "err", err)
		}
	}
	return last, silent
}

// replies checks that pings come back.
func (d *Daemon) replies(now time.Time) health.Check {
	d.health.mu.Lock()
	replyClock := d.health.started
	d.health.mu.Unlock()
	lastReply, waiting := d.st.ReplyStatus()
	pingable := 0
	d.st.View(func(st *store.State) {
		for _, r := range st.Remailers {
			if r.PingIt && r.Status != store.StatusDead && r.Status != store.StatusDisabled &&
				r.Status != store.StatusNotARemailer && len(keys.Pingable(r, now, d.cfg.Keys.Retention)) > 0 {
				pingable++
			}
		}
		// Pings sent before a restart count from it: the replies that
		// waited in the Maildir are read in the first minute.
		if st.Health != nil && !st.Health.ReplyClock.IsZero() {
			replyClock = st.Health.ReplyClock
		}
	})
	if !waiting.IsZero() && waiting.Before(replyClock) {
		waiting = replyClock
	}
	return health.Replies(lastReply, waiting, pingable, d.cfg.Schedule.PingInterval, now)
}

// HealthChecks runs the checks at now (design §10.2).
func (d *Daemon) HealthChecks(now time.Time) []health.Check {
	h := &d.health
	h.mu.Lock()
	started, lastScan, behind, stErr, stRan := h.started, h.lastScan, h.behind, h.selfTestErr, h.selfTestRan
	h.mu.Unlock()

	sent, failed, limited := h.sends.Counts(now)
	gen, genErr := readGenerated(filepath.Join(d.cfg.Paths.ResultsDir, "mlist2.txt"))

	var (
		published         int
		expiring, pending []string
		bounces           map[string]time.Time
		peers             = map[string]health.Peer{}
		disagree, stale   []string
		unfetched         []string
	)
	d.st.View(func(st *store.State) {
		public, _ := output.Keyrings(st, now, d.cfg.Keys.RequireProof)
		published = len(public)
		for _, pk := range public {
			if r := find(st, pk.Address); r != nil && pk.Expires.End().Sub(now) < health.KeyExpiryWarn && !hasSuccessor(r, pk) {
				expiring = append(expiring, fmt.Sprintf("%s (expires %s)", pk.Nick, pk.Expires))
			}
		}
		slices.Sort(expiring)
		for _, p := range st.Pending {
			if name, public := publicName(st, p.Address); !p.Rejected && public {
				pending = append(pending, fmt.Sprintf("%s: %s %s", name, p.Kind, p.New))
			} else if !p.Rejected {
				pending = append(pending, name+": "+p.Kind)
			}
		}
		if st.Health != nil {
			bounces = map[string]time.Time{}
			for addr, at := range st.Health.Bounces {
				if name, _ := publicName(st, addr); at.After(bounces[name]) {
					bounces[name] = at
				}
			}
			for _, p := range d.cfg.Peers {
				if ps := st.Health.Peers[p.Name]; ps != nil {
					peer := health.Peer{Checked: ps.Checked, Generated: ps.Generated, Err: ps.Err}
					peers[p.Name] = peer
					if peer.Stale(now) {
						stale = append(stale, p.Name)
						continue
					}
					if ps.KeysErr != "" {
						unfetched = append(unfetched, p.Name)
						continue
					}
					for _, k := range ps.Keys {
						disagree = append(disagree, p.Name+": "+k)
					}
				}
			}
		}
	})

	checks := []health.Check{
		health.Scan(lastScan, behind, started, now),
		d.replies(now),
		health.Sends(sent, failed, limited),
		health.Mlist2(gen, genErr, d.cfg.Schedule.StatsInterval, started, now),
		health.Keys(published, expiring),
		health.SelfTest(stErr, stRan, now),
		health.Journals(d.st.JournalErrors()),
		health.Pending(pending),
		health.Bounces(bounces, now),
	}
	for _, p := range []struct{ name, path string }{{"state", d.cfg.Paths.StateDir}, {"results", d.cfg.Paths.ResultsDir}} {
		free, bytes, err := diskFree(p.path)
		if err != nil {
			d.log.Warn("free space unknown", "dir", p.path, "err", err)
		}
		checks = append(checks, health.Disk(p.name, free, bytes, err))
	}
	for _, p := range d.cfg.Peers {
		checks = append(checks, health.PeerCheck(p.Name, peers[p.Name], now))
	}
	if len(d.cfg.Peers) > 0 {
		checks = append(checks, health.PeerKeys(disagree, stale, unfetched))
	}
	return checks
}

// publicName is how the status, which is public, names the remailer at
// addr: by its address if the published files list it, else by its id, as
// in `go-echolot status`.
func publicName(st *store.State, addr string) (name string, public bool) {
	r := find(st, addr)
	switch {
	case r == nil:
		return "a deleted remailer", false
	case r.Conf == nil || !output.ListIt(r.ShowIt, r.Conf.Caps):
		return fmt.Sprintf("remailer id %d", r.ID), false
	}
	return addr, true
}

// hasSuccessor reports whether r has a key that can follow pk: active or
// in quarantine, expiring later.
func hasSuccessor(r *store.Remailer, pk replies.ParsedKey) bool {
	for _, k := range r.Keys {
		if k.KeyID != pk.KeyID && (k.State == store.KeyStateActive || k.State == store.KeyStateQuarantined) &&
			k.Expires.After(pk.Expires) {
			return true
		}
	}
	return false
}

// readGenerated returns the Generated: time of the mlist2.txt at path.
func readGenerated(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, errors.New("mlist2.txt not written yet")
	}
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err // without the path: the status is public
		}
		return time.Time{}, fmt.Errorf("mlist2.txt: %w", err)
	}
	t, err := health.ParseGenerated(data)
	if err != nil {
		return time.Time{}, fmt.Errorf("mlist2.txt: %w", err)
	}
	return t, nil
}

// recordBounce keeps the time of a bounce for remailer addr, and forgets
// those too old to count.
func (d *Daemon) recordBounce(addr string, at time.Time) error {
	return d.st.Update(func(st *store.State) error {
		b := st.HealthState().Bounces
		maps.DeleteFunc(b, func(_ string, t time.Time) bool { return at.Sub(t) > health.BounceWindow })
		if at.After(b[addr]) { // one that is tried again may be older
			b[addr] = at.UTC()
		}
		return nil
	})
}

// notify mails the operator (health.notify) about the checks that are due
// (health.Due).  A failed send is tried again after notifyRetry.
func (d *Daemon) notify(ctx context.Context, r *health.Report, now time.Time) {
	to := d.cfg.Health.Notify
	if to == "" {
		return
	}
	h := &d.health
	h.mu.Lock()
	if h.notified == nil {
		h.notified = map[string]health.Notice{}
		d.st.View(func(st *store.State) {
			if st.Health == nil {
				return
			}
			for name, n := range st.Health.Notified {
				var l health.Level
				if l.UnmarshalText([]byte(n.State)) == nil {
					h.notified[name] = health.Notice{State: l, Sent: n.Sent}
				}
			}
		})
	}
	due := health.Due(r.Checks, h.notified, now)
	wait := now.Before(h.notifyAfter)
	h.mu.Unlock()
	if len(due) == 0 || wait {
		return
	}
	subject, body := health.Digest(r, due)
	if err := d.mailOperator(ctx, subject, body, now); err != nil {
		h.mu.Lock()
		h.notifyAfter = now.Add(notifyRetry)
		h.mu.Unlock()
		d.log.Error("health mail not sent; trying again later", "to", to, "retry", notifyRetry, "err", err)
		return
	}
	var names []string
	h.mu.Lock()
	for _, c := range due {
		h.notified[c.Name] = health.Notice{State: c.State, Sent: now.UTC()}
		names = append(names, c.Name+"="+c.State.String())
	}
	// Forget the checks that are gone (a peer taken out of the config).
	maps.DeleteFunc(h.notified, func(name string, _ health.Notice) bool {
		return !slices.ContainsFunc(r.Checks, func(c health.Check) bool { return c.Name == name })
	})
	saved := map[string]store.Notice{}
	for name, n := range h.notified {
		saved[name] = store.Notice{State: n.State.String(), Sent: n.Sent}
	}
	h.mu.Unlock()
	d.log.Info("health mail sent", "to", to, "checks", strings.Join(names, " "))
	err := d.st.Update(func(st *store.State) error {
		st.HealthState().Notified = saved
		return nil
	})
	if err != nil {
		d.log.Error("health mail not recorded in state.json", "err", err)
	}
}

// mailOperator sends a health mail to health.notify, from pinger.address,
// within notifyTime.
func (d *Daemon) mailOperator(ctx context.Context, subject string, body []byte, now time.Time) error {
	to, from := d.cfg.Health.Notify, d.cfg.Pinger.Address
	_, domain, _ := strings.Cut(from, "@")
	data, err := mailout.ComposeRequest(from, to, ascii(subject), []byte(ascii(string(body))), now, domain)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, notifyTime)
	defer cancel()
	return d.notifier.Send(ctx, mailout.Mail{EnvelopeFrom: from, Rcpt: []string{to}, Data: data})
}

// dailyStatus mails r to health.notify once a day at
// health.daily_status_mail, so the operator knows the pinger still runs
// (design §10.2).  A daemon that was down at that time mails once it is
// back; a new one (no daily_sent in state.json) waits for the next time
// after its start.  A failed send is tried again after notifyRetry.
func (d *Daemon) dailyStatus(ctx context.Context, r *health.Report, now time.Time) {
	at, ok, _ := d.cfg.Health.DailyStatus()
	if d.cfg.Health.Notify == "" || !ok {
		return
	}
	h := &d.health
	h.mu.Lock()
	if !h.dailyLoaded {
		h.dailyLoaded = true
		d.st.View(func(st *store.State) {
			if st.Health != nil {
				h.dailySent = st.Health.DailySent
			}
		})
	}
	last, started := h.dailySent, h.started
	if last.IsZero() {
		last = started
	}
	due := lastDaily(now, at).After(last) && !now.Before(h.dailyAfter)
	h.mu.Unlock()
	if !due {
		return
	}
	subject, body := health.Daily(r, started)
	if err := d.mailOperator(ctx, subject, body, now); err != nil {
		h.mu.Lock()
		h.dailyAfter = now.Add(notifyRetry)
		h.mu.Unlock()
		d.log.Error("daily status mail not sent; trying again later", "to", d.cfg.Health.Notify, "retry", notifyRetry, "err", err)
		return
	}
	h.mu.Lock()
	h.dailySent = now.UTC()
	h.mu.Unlock()
	d.log.Info("daily status mail sent", "to", d.cfg.Health.Notify, "state", r.State.String())
	if err := d.st.Update(func(st *store.State) error {
		st.HealthState().DailySent = now.UTC()
		return nil
	}); err != nil {
		d.log.Error("daily status mail not recorded in state.json", "err", err)
	}
}

// lastDaily is the latest time of day at (UTC) not after now.
func lastDaily(now time.Time, at time.Duration) time.Time {
	u := now.UTC()
	t := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).Add(at)
	if t.After(u) {
		t = t.AddDate(0, 0, -1)
	}
	return t
}

// warnDailyStatus logs whether the daily status mail is on, as a warning
// when it is off: at the start and at each SIGHUP.
func (d *Daemon) warnDailyStatus() {
	at, ok, _ := d.cfg.Health.DailyStatus()
	switch {
	case !ok:
		d.log.Warn("daily status mail is off: set health.daily_status_mail to \"minute [hour]\" (UTC), e.g. \"15 03\"")
	case d.cfg.Health.Notify == "":
		d.log.Warn("daily status mail is off: health.daily_status_mail is set, but health.notify is empty")
	default:
		d.log.Info("daily status mail", "to", d.cfg.Health.Notify, "at", fmt.Sprintf("%02d:%02d UTC", int(at.Hours()), int(at.Minutes())%60))
	}
}

// ascii replaces what isn't printable ASCII, keeping newlines and tabs.
func ascii(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r >= 0x20 && r <= 0x7e {
			return r
		}
		return '?'
	}, s)
}

// peerResult is what one round of fetches found for a peer.
type peerResult struct {
	generated time.Time
	err       error
	keys      []string // disagreements; nil with keysErr set: not compared
	keysErr   error
}

// publicKeyIDs maps each listed address to its key in the public keyring.
func publicKeyIDs(st *store.State, at time.Time, requireProof bool) map[string]string {
	public, _ := output.Keyrings(st, at, requireProof)
	ids := make(map[string]string, len(public))
	for _, k := range public {
		ids[canonical(k.Address)] = k.KeyID
	}
	return ids
}

// CheckPeers fetches every peer's mlist2.txt and pubring.mix (design
// §10.2), all at once, and keeps what they show.
func (d *Daemon) CheckPeers(ctx context.Context, at time.Time) {
	var ours map[string]string // address -> keyid of our public keyring
	d.st.View(func(st *store.State) {
		ours = publicKeyIDs(st, at, d.cfg.Keys.RequireProof)
	})
	results := make([]peerResult, len(d.cfg.Peers))
	var wg sync.WaitGroup
	for i, p := range d.cfg.Peers {
		wg.Go(func() { results[i] = d.checkPeer(ctx, p, ours) })
	}
	wg.Wait()
	err := d.st.Update(func(st *store.State) error {
		hs := st.HealthState()
		maps.DeleteFunc(hs.Peers, func(name string, _ *store.PeerStatus) bool {
			return !slices.ContainsFunc(d.cfg.Peers, func(p config.Peer) bool { return p.Name == name })
		})
		for i, p := range d.cfg.Peers {
			res := results[i]
			ps := hs.Peers[p.Name]
			if ps == nil {
				ps = &store.PeerStatus{}
				hs.Peers[p.Name] = ps
			}
			if (health.Peer{Generated: ps.Generated}).Stale(at) {
				ps.Keys = nil // from before it went stale
			}
			ps.Checked = at.UTC()
			ps.Err = ""
			if res.err != nil {
				ps.Err = publicError(res.err)
			} else {
				// Never later than now: a peer with a clock far ahead
				// would stay ok however long it's down.
				ps.Generated = res.generated
				if ps.Generated.After(at) {
					ps.Generated = at.UTC()
				}
			}
			ps.KeysErr = ""
			if res.keysErr != nil {
				ps.KeysErr = bounded(res.keysErr.Error())
			} else {
				ps.Keys = res.keys
			}
			if (health.Peer{Generated: ps.Generated}).Stale(at) {
				ps.Keys, results[i].keys = nil, nil // old keys: not compared
			}
		}
		return nil
	})
	if err != nil {
		d.log.Error("peer checks not saved", "err", err)
	}
	for i, p := range d.cfg.Peers {
		res := results[i]
		switch {
		case res.err != nil:
			d.log.Warn("peer not fetched", "peer", p.Name, "url", p.Mlist2, "err", bounded(res.err.Error()))
		default:
			d.log.Debug("peer fetched", "peer", p.Name, "generated", res.generated.Format(time.RFC3339))
		}
		if res.keysErr != nil {
			d.log.Info("peer pubring not fetched", "peer", p.Name, "url", p.PubringURL(), "err", bounded(res.keysErr.Error()))
		}
		for _, k := range res.keys {
			d.log.Info("peer key disagreement", "peer", p.Name, "key", k)
		}
	}
}

// publicError is why a fetch failed, for the status, which is public: an
// error of the connection can name our own address, a proxy, a name server
// or the whole URL.  The log has it.
func publicError(err error) string {
	var ne net.Error
	switch {
	case !errors.As(err, &ne): // what the peer answered
		return bounded(err.Error())
	case ne.Timeout():
		return "timed out"
	}
	return "no usable answer (the log has why)"
}

// checkPeer fetches one peer's files.
func (d *Daemon) checkPeer(ctx context.Context, p config.Peer, ours map[string]string) peerResult {
	var res peerResult
	data, err := d.fetch(ctx, p.Mlist2)
	if err == nil {
		res.generated, err = health.ParseGenerated(data)
	}
	res.err = err
	data, err = d.fetch(ctx, p.PubringURL())
	if err != nil {
		res.keysErr = err
		return res
	}
	theirs := replies.ParseKey(data).Keys
	if len(theirs) == 0 {
		res.keysErr = errors.New("no keys in it")
		return res
	}
	res.keys = []string{}
	for _, k := range theirs {
		if id, ok := ours[canonical(k.Address)]; ok && id != k.KeyID {
			res.keys = append(res.keys, fmt.Sprintf("%s ours %s, theirs %s", k.Address, id, k.KeyID))
		}
	}
	slices.Sort(res.keys)
	res.keys = slices.Compact(res.keys)
	if len(res.keys) > maxPeerKeys {
		res.keys = res.keys[:maxPeerKeys]
	}
	return res
}

// fetch gets url, at most maxPeerFile bytes.
func (d *Daemon) fetch(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, peerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "go-echolot/"+d.Version)
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPeerFile {
		return nil, fmt.Errorf("more than %d bytes", maxPeerFile)
	}
	return data, nil
}

// canonical lower-cases an address's domain, to compare addresses.
func canonical(addr string) string {
	l, dom, ok := strings.Cut(addr, "@")
	if !ok {
		return addr
	}
	return l + "@" + strings.ToLower(dom)
}
