package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-while/go-echolot/internal/keys"
	"github.com/go-while/go-echolot/internal/mailin"
	"github.com/go-while/go-echolot/internal/mailout"
	"github.com/go-while/go-echolot/internal/output"
	"github.com/go-while/go-echolot/internal/pinger"
	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/sched"
	"github.com/go-while/go-echolot/internal/stats"
	"github.com/go-while/go-echolot/internal/store"
	"github.com/go-while/go-echolot/internal/token"
)

// Pings sends the pings due at the tick at (design §4.2, §8.3): one per
// pingable key of every remailer with pingit, at the key's hashed slot.
// With now set, it pings the keys of only (or of all remailers) at once:
// sendpings.  It returns how many were not sent, counting the addresses
// of only that matched nothing to ping.
func (d *Daemon) Pings(ctx context.Context, at time.Time, only []string, now bool) (failed int) {
	type ping struct {
		id      int
		addr    string
		key     replies.ParsedKey
		counted bool
	}
	var due []ping
	s := d.cfg.Schedule
	d.st.View(func(st *store.State) {
		for _, addr := range slices.Sorted(maps.Keys(st.Remailers)) {
			r := st.Remailers[addr]
			// Pinging goes on in "ttl timeout", so the stats show the
			// outage, but not when dead or disabled (§8.5).
			if !r.PingIt || r.Status == store.StatusDead || r.Status == store.StatusDisabled || r.Status == store.StatusNotARemailer {
				continue
			}
			if len(only) > 0 && !slices.ContainsFunc(only, func(a string) bool { return keys.SameAddress(a, addr) }) {
				continue
			}
			// Only pings to the key chosen for publishing count in the stats
			// (§13 question 18).  That's decided now and kept in the journal,
			// so a later change of the key can't turn lost pings into losses.
			chosen := keys.Publishable(r, at, d.cfg.Keys.RequireProof)
			for _, k := range keys.Pingable(r, at, d.cfg.Keys.Retention) {
				if now || sched.Due(d.schedKey, addr+"|mix|"+k.KeyID, at, s.PingInterval, s.Tick) {
					due = append(due, ping{r.ID, addr, parsedKey(k), k == chosen})
				}
			}
		}
	})
	if now {
		var queued []string
		for _, p := range due {
			queued = append(queued, p.addr)
		}
		failed = d.unmatched("sendpings: not a pinged remailer with a key to ping", only, queued)
	}
	withFrom := sched.WithFrom(at, s.PingInterval)
	for i, p := range due {
		if ctx.Err() != nil {
			d.log.Warn("tick over: pings left for their next slot", "left", len(due)-i)
			return failed + len(due) - i
		}
		err := d.sendPing(ctx, p.id, p.addr, p.key, withFrom, p.counted)
		if errors.Is(err, mailout.ErrRateLimited) {
			d.log.Warn("mail.max_per_hour reached: pings left", "left", len(due)-i)
			return failed + len(due) - i
		}
		if err != nil {
			d.log.Warn("ping", "remailer", p.addr, "keyid", p.key.KeyID, "err", err)
			failed++
		}
	}
	return failed
}

// sendPing records the ping, then builds and sends it.  Any failure here
// is ours, an abort, which doesn't count as a lost ping (§5.3, §8.4): even
// a 5xx comes from our own relay or sendmail; the remailer's side refuses
// with a bounce later.
func (d *Daemon) sendPing(ctx context.Context, id int, addr string, k replies.ParsedKey, withFrom, counted bool) error {
	sent := d.tokenTime(token.KindPing, 0)
	p, err := d.st.AddPing(store.Ping{Addr: addr, KeyID: k.KeyID, WithFrom: withFrom, Counted: counted, Sent: sent})
	if err != nil {
		return err // not recorded, not sent
	}
	abort := func(err error) error {
		if aerr := d.st.PingAborted(p.ID, bounded(err.Error())); aerr != nil {
			d.log.Error("ping abort not saved", "id", p.ID, "err", aerr)
		}
		return err
	}
	sealed, err := pinger.Seal(&d.macKey, &d.boxKey, pinger.Body{
		Remailer: addr, Type: pinger.TypeMix, KeyID: k.KeyID, WithFrom: withFrom, Sent: p.Sent, ID: p.ID,
	}, d.cfg.Stats.RandomGarbage, rand.Reader)
	if err != nil {
		return abort(err)
	}
	to, err := d.minter.Address(token.Token{Kind: token.KindPing, Time: p.Sent})
	if err != nil {
		return abort(err)
	}
	hop, mailData, err := d.encoder.Encode(ctx, []pinger.Hop{pinger.HopOf(k)},
		pinger.Mail(to, d.cfg.Pinger.Address, withFrom, sealed))
	if err != nil {
		return abort(err)
	}
	envelope := d.cfg.Pinger.Address
	if d.cfg.Pinger.RecipientDelimiter != "" {
		if envelope, err = d.minter.Address(token.Token{Kind: token.KindBounce, ID: id, Time: d.tokenTime(token.KindBounce, id)}); err != nil {
			return abort(err)
		}
	}
	err = d.mailer.Send(ctx, mailout.Mail{EnvelopeFrom: envelope, Rcpt: []string{hop}, Data: d.addDateID(mailData, p.Sent)})
	if err != nil {
		return abort(err)
	}
	d.log.Debug("ping sent", "remailer", addr, "keyid", k.KeyID, "id", p.ID)
	return nil
}

// addDateID adds Date and Message-ID to yamn's output, which has only
// To, From and Subject (§6.3).  sendmail would add them; SMTP doesn't.
func (d *Daemon) addDateID(mail []byte, now time.Time) []byte {
	var r [8]byte
	rand.Read(r[:])
	_, domain, _ := strings.Cut(d.cfg.Pinger.Address, "@")
	h := fmt.Sprintf("Date: %s\nMessage-ID: <%s.%s@%s>\n",
		now.UTC().Format("Mon, 02 Jan 2006 15:04:05 +0000"), now.UTC().Format("20060102150405"), hex.EncodeToString(r[:]), domain)
	return append([]byte(h), mail...)
}

// receivePing handles a ping that came back: it must match the journal
// entry it claims to be, then it is done, and its key is proven (§9.2).
func (d *Daemon) receivePing(tok token.Token, m *mailin.Message) error {
	body, err := replies.Body(m.Header, m.Body)
	if err != nil {
		return mailin.Permanent(err)
	}
	b, err := pinger.Open(&d.macKey, &d.boxKey, body)
	if err != nil {
		return mailin.Permanent(fmt.Errorf("ping: %w", err))
	}
	if b.Chain() {
		return mailin.Permanent(errors.New("a chain ping on a plain ping token"))
	}
	p, ok := d.st.Ping(b.ID)
	switch {
	case !ok:
		return mailin.Permanent(fmt.Errorf("ping %d is not in the journal (expired?)", b.ID))
	case p.Addr != b.Remailer || p.KeyID != b.KeyID || !p.Sent.Equal(b.Sent) || !tok.Time.Equal(p.Sent):
		return mailin.Permanent(fmt.Errorf("ping %d doesn't match the journal", b.ID))
	}
	received := m.Delivered
	if d.cfg.Compat.LatencyFrom == "processing" {
		received = d.clock.Now()
	}
	latency := max(int64(received.Sub(p.Sent)/time.Second), 0)
	if _, _, err := d.markSilence(d.clock.Now()); err != nil { // it may end with this ping
		return err // try again: afterwards nothing shows how long it was
	}
	_, news, err := d.st.PingDone(p.ID, received, latency)
	if err != nil {
		return err // transient: try again
	}
	// The proof is applied whether or not the done is new: after a crash
	// between the two writes, the mail comes again and must still prove
	// the key.  SetProven keeps the first time.
	var proven, changed, back bool
	err = d.st.Update(func(st *store.State) error {
		if r := st.Remailers[p.Addr]; r != nil {
			if k := r.Keys[p.KeyID]; k != nil {
				now := d.clock.Now()
				chosen := keys.Publishable(r, now, d.cfg.Keys.RequireProof)
				fresh := p.Sent.After(k.AnsweredAt) // else it came before, or a newer one did
				if fresh {
					k.AnsweredAt = p.Sent
				}
				proven = keys.SetProven(k, received)
				changed = keys.Publishable(r, now, d.cfg.Keys.RequireProof) != chosen
				if fresh && now.Sub(p.Sent) <= keys.AnswerMaxAge {
					back = keys.RestoreTTL(r) // it is alive, whatever became of our requests
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if news {
		d.log.Debug("ping back", "remailer", p.Addr, "keyid", p.KeyID, "latency", latency)
		if err := d.st.Update(func(st *store.State) error {
			recordFromline(st, p.Addr, p.WithFrom, m.Header.Get("From"), body, received)
			return nil
		}); err != nil {
			d.log.Error("fromline not saved", "remailer", p.Addr, "err", err)
		}
	}
	if back {
		d.log.Info("remailer active again: a ping to it came back", "remailer", p.Addr)
	}
	if proven {
		d.log.Info("key proven: a ping to it came back", "remailer", p.Addr, "keyid", p.KeyID)
	}
	if proven || changed {
		d.loop.Trigger(jobPubring)
	}
	return nil
}

// BuildStats writes mlist2.txt and mlist.txt (design §7.3-7.4).  It
// returns how many writes failed.  While no ping of any remailer comes back,
// most likely our own mail doesn't work: the files stay as they are and get
// old, instead of saying that every remailer fails.
func (d *Daemon) BuildStats(at time.Time) (failed int) {
	if last, silent, err := d.markSilence(at); silent {
		if err != nil {
			d.log.Error("pause not saved", "err", err)
		}
		d.log.Warn("stats not written: no replies to any pings", "since", last)
		return 1
	}
	since := at.Add(-time.Duration(d.cfg.Stats.Days) * 24 * time.Hour)
	params := stats.Params{Days: d.cfg.Stats.Days, Weights: d.cfg.Stats.Weights,
		SkewAbs: d.cfg.Stats.SkewAbs, SkewPercent: d.cfg.Stats.SkewPercent}
	type rem struct {
		nick, addr, caps string
		showIt           bool
		counted          func(store.Ping) bool
		pauses           store.Pauses
	}
	var rems []rem
	var htmlRems []output.Remailer
	d.st.View(func(st *store.State) {
		for _, r := range st.Remailers {
			if r.Conf != nil {
				htmlRems = append(htmlRems, output.Remailer{ID: r.ID, Nick: r.Conf.Nick, Address: r.Address,
					Caps: r.Conf.Caps, ListIt: output.ListIt(r.ShowIt, r.Conf.Caps), Fromlines: maps.Clone(st.Fromlines[r.Address])})
			}
			if r.Conf == nil || len(r.Keys) == 0 {
				continue
			}
			ks := maps.Clone(r.Keys)
			rems = append(rems, rem{r.Conf.Nick, r.Address, r.Conf.Caps, r.ShowIt, d.countedPing(ks, at), slices.Clone(r.Pauses)})
		}
	})
	var rows []output.Row
	for _, r := range rems {
		outs, dones := d.st.Pings(r.addr, since)
		var out []time.Time
		var done []stats.Done
		for _, p := range outs {
			if r.counted(p) && !r.pauses.Contains(p.Sent) {
				out = append(out, p.Sent)
			}
		}
		for _, p := range dones {
			if r.counted(p) {
				done = append(done, stats.Done{Sent: p.Sent, Latency: p.Latency})
			}
		}
		res := stats.Calculate(out, done, at, params)
		if res.Clamped > 0 {
			d.log.Warn("pings sent in the future (clock skew?)", "remailer", r.addr, "pings", res.Clamped)
		}
		rows = append(rows, output.Row{Nick: r.nick, Address: r.addr, Caps: r.caps,
			ListIt: output.ListIt(r.showIt, r.caps), Stats: res})
	}
	pubSec, privSec := d.chainSections(rows, at)
	for _, w := range []struct {
		dir  string
		perm os.FileMode // if it doesn't exist yet
		rows []output.Row
		sec  output.Sections
		sign output.SignFunc
	}{{d.cfg.Paths.PrivateResultsDir, 0o700, rows, privSec, nil}, {d.cfg.Paths.ResultsDir, 0o755, output.Public(rows), pubSec, d.signer.sign(at)}} {
		if err := os.MkdirAll(w.dir, w.perm); err != nil {
			d.log.Error("stats", "dir", w.dir, "err", err)
			failed++
			continue
		}
		if err := output.WriteStats(w.dir, w.rows, w.sec, at, d.cfg.Stats.SortByLatency, d.cfg.Compat.MetaFiles, w.sign); err != nil {
			d.log.Error("stats not written or not signed", "dir", w.dir, "err", err)
			failed++
		}
	}
	// The HTML pages, public only (§7.5), from the same rows.
	replies, err := output.ReadReplies(filepath.Join(d.cfg.Paths.StateDir, thesaurusDir))
	if err != nil {
		d.log.Error("thesaurus", "err", err)
		failed++
	}
	err = output.WriteHTML(d.cfg.Paths.ResultsDir, output.Pages{
		Site: output.Site{Name: d.cfg.Pinger.Sitename, Operator: d.cfg.Pinger.OperatorAddress, Version: d.Version,
			PingerKey: d.signer.pingerKey()},
		Rows:     rows,
		Sections: pubSec, SortByLatency: d.cfg.Stats.SortByLatency,
		Remailers: htmlRems, Replies: replies, Meta: d.cfg.Compat.MetaFiles,
	}, at)
	if err != nil {
		d.log.Error("HTML pages not written", "err", err)
		failed++
	}
	return failed
}

// countedPing returns which pings of a remailer with keys ks count in its
// stats (§13 questions 3 and 18): those whose key was published when they
// were sent (Ping.Counted, decided then), whatever became of the key.  With
// compat.drop_pings_with_key, as in Echolot, not those whose key wasn't
// listed for keys.retention.
func (d *Daemon) countedPing(ks map[string]*store.Key, at time.Time) func(store.Ping) bool {
	return func(p store.Ping) bool {
		k := ks[p.KeyID]
		return p.Counted && (!d.cfg.Compat.DropPingsWithKey || k != nil && at.Sub(k.LastSeen) <= d.cfg.Keys.Retention)
	}
}

// sections reads the operator's optional texts from the state dir:
// sameop.txt, broken1.txt, broken2.txt (E:Stats.pm:668-679; chain pings
// are phase 3, so a missing file leaves its section out).
func (d *Daemon) sections() output.Sections {
	read := func(name string) *string {
		b, err := os.ReadFile(filepath.Join(d.cfg.Paths.StateDir, name))
		if err != nil {
			return nil
		}
		s := string(bytes.TrimRight(b, "\n"))
		return &s
	}
	return output.Sections{SameOp: read("sameop.txt"), Broken1: read("broken1.txt"), Broken2: read("broken2.txt")}
}

// parsedKey is a stored key as the encoder and the writers want it.
func parsedKey(k *store.Key) replies.ParsedKey {
	return replies.ParsedKey{
		SummaryLine: replies.SummaryLine{Nick: k.Nick, Address: k.Address, KeyID: k.KeyID,
			Version: k.Version, Caps: k.Caps, Created: k.Created, Expires: k.Expires},
		PK: [32]byte(k.PK),
	}
}
