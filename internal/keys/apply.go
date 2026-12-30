package keys

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-while/go-echolot/internal/civil"
	"github.com/go-while/go-echolot/internal/config"
	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/store"
)

// reply is one key or conf reply being applied to rem.
type reply struct {
	st       *store.State
	rem      *store.Remailer
	tok      time.Time // token time: when the request was sent
	received time.Time // when the reply was delivered
	now      time.Time
	cfg      config.Keys
	res      []Result

	suggested map[string]bool // addresses suggest saw in this reply
	dropped   int             // new addresses suggest left out: MaxSuggestions
	base      *store.Key      // rotationBase before this reply; room keeps it
	noRoom    int             // new keys left out: MaxKeys
}

func (r *reply) add(keyid string, d Decision, format string, args ...any) {
	r.res = append(r.res, Result{Address: r.rem.Address, KeyID: keyid, Decision: d, Reason: fmt.Sprintf(format, args...)})
}

// source names rem in suggestions: its nick, or its address while unpinned.
func source(rem *store.Remailer) string {
	if rem.Nick != "" {
		return rem.Nick
	}
	return rem.Address
}

// ApplyKeyReply applies the keys of a remailer-key reply that came back on
// a token for rem (§9.1, §9.2).  tok is the token time, received the
// delivery time, now the processing time; the token's age was checked by
// the caller.
//
// Lines for other addresses become Suggestions and aren't stored.  The
// others are checked (CheckKey); replays are ignored.  A new keyid is
// accepted when it's a normal rotation with an acceptable nick, else it
// is stored quarantined with a PendingChange.  A new key is
// stored only if there is room (MaxKeys).
func ApplyKeyReply(st *store.State, rem *store.Remailer, keys []replies.ParsedKey, tok, received, now time.Time, cfg config.Keys) []Result {
	r := &reply{st: st, rem: rem, tok: tok.UTC(), received: received.UTC(), now: now.UTC(), cfg: cfg}
	// yamn sends one key; with more, the older first, so a rotation inside
	// one reply is judged in order
	keys = slices.Clone(keys)
	slices.SortStableFunc(keys, func(a, b replies.ParsedKey) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		if c := a.Expires.Compare(b.Expires); c != 0 {
			return c
		}
		return strings.Compare(a.KeyID, b.KeyID)
	})
	r.base = rotationBase(rem, r.now, cfg.RequireProof)
	alive := false
	for _, pk := range keys {
		if r.key(pk) {
			alive = true
		}
	}
	if alive && RestoreTTL(rem) {
		r.add("", Accepted, "remailer is alive again")
	}
	if r.noRoom > 0 {
		r.add("", Ignored, "%d new keys not stored: %d keys held already", r.noRoom, MaxKeys)
	}
	r.addDropped()
	return r.res
}

// key applies one key line and reports whether it showed rem is alive
// (it passed CheckKey and wasn't a replay).
func (r *reply) key(pk replies.ParsedKey) bool {
	rem := r.rem
	if !SameAddress(pk.Address, rem.Address) {
		if o := findRemailer(r.st, pk.Address); o != nil {
			r.res = append(r.res, Result{Address: pk.Address, KeyID: pk.KeyID, Decision: Ignored,
				Reason: "listed in the key reply of " + source(rem)})
			return false
		}
		r.suggest(pk.Address, "key reply of "+source(rem))
		return false
	}
	if err := CheckKey(pk, rem, civil.Of(r.now)); err != nil {
		r.add(pk.KeyID, Rejected, "%v", err)
		return false
	}
	if pk.Nick == rem.Nick {
		r.pin(pk.Nick) // it still calls itself that, whatever becomes of the key
	}
	// An expired key that was never proven counts as a new one, on a newer token.
	if k := rem.Keys[pk.KeyID]; k != nil && (k.State == store.KeyStateRejected || Proven(k) || Valid(k, r.now) || !r.tok.After(k.LastSeen)) {
		return r.knownKey(k, pk)
	}

	nickWhy := nickProblem(r.st, rem, pk.Nick)
	if i := slices.IndexFunc(r.st.Pending, func(pc store.PendingChange) bool {
		return pc.Address == rem.Address && pc.Kind == store.PendingNickChange && pc.New == pk.Nick && pc.Rejected
	}); nickWhy != "" && i >= 0 {
		// Not stored: any number of keys may name it.
		fresh := r.tok.After(r.st.Pending[i].LastSeen)
		r.pend(store.PendingNickChange, rem.Nick, pk.Nick) // seen again
		r.add(pk.KeyID, Rejected, "nick change to %s was rejected by the operator", pk.Nick)
		return fresh
	}
	if k := newestProven(rem); k != nil && r.tok.Before(k.LastSeen) {
		// It could count as the older one (FirstSeen).  If that is its own
		// reply, only late, the next one lists it too.
		r.add(pk.KeyID, Ignored, "new, but on a token from before %s was last seen", k.KeyID)
		return false
	}
	cur := rotationBase(rem, r.now, r.cfg.RequireProof)
	keyWhy := rotationProblem(cur, pk.Created, r.now, r.cfg.RotationWindow)
	if !r.room() {
		r.noRoom++
		return false // it may be a replay: the key isn't there to tell
	}
	k := &store.Key{
		KeyID: pk.KeyID, Nick: pk.Nick, Address: pk.Address, Version: pk.Version, Caps: pk.Caps,
		Created: pk.Created, Expires: pk.Expires, PK: store.PublicKey(pk.PK),
		FirstSeen: r.tok, LastSeen: r.tok, LastReceived: r.received, Sightings: 1, SightedAt: r.tok,
		State: store.KeyStateQuarantined,
	}
	if rem.Keys == nil {
		rem.Keys = map[string]*store.Key{}
	}
	rem.Keys[k.KeyID] = k

	if nickWhy == "" && keyWhy == "" {
		r.pin(pk.Nick)
		k.State = store.KeyStateActive
		switch {
		case cur != nil:
			r.add(k.KeyID, Rotation, "current key %s expires %s", cur.KeyID, cur.Expires)
		case len(rem.Keys) == 1:
			r.add(k.KeyID, Accepted, "first key")
		default:
			r.add(k.KeyID, Accepted, "no valid key")
		}
		return true
	}
	var why []string
	if nickWhy != "" {
		r.pend(store.PendingNickChange, rem.Nick, pk.Nick)
		why = append(why, nickWhy)
	}
	if keyWhy != "" {
		r.pend(store.PendingKeyChange, cur.KeyID, k.KeyID)
		why = append(why, keyWhy)
	}
	r.add(k.KeyID, Quarantined, "%s", strings.Join(why, "; "))
	return true
}

// room reports whether rem can store another key, and makes room for it if
// needed: every valid key is pinged, so without a limit one reply of 1 MiB
// could use up mail.max_per_hour for all remailers.  With MaxKeys held, the
// new key takes the place of the unproven one last seen longest ago, in a
// reply to an older request.  So one stolen token, used again and again,
// can't keep out the remailer's next key for longer than until the reply to
// a newer request.  The key that was current before this reply stays, and the
// old keys of pending key changes: resolve looks at when they were last seen.
// Proven keys older than the newest active one, or silent for a day and not that
// one, don't count: a forgotten key could be taken for a new one, but somebody
// who lists them with new dates, or got own keys proven, mustn't keep out the
// next key.  With MaxOldKeys of them, the oldest goes that isn't r.base or the
// old key of a pending change.
func (r *reply) room() bool {
	n, old := 0, 0
	var out, oldest *store.Key // the ones to go
	newest := newestProven(r.rem)
	for _, k := range r.rem.Keys {
		if k.State != store.KeyStateRejected && Proven(k) && (older(k, newest) || silent(r.rem, k, newest, r.now)) {
			old++
			if k != r.base && !r.replacing(k) && (oldest == nil || keyBefore(oldest, k) < 0) {
				oldest = k
			}
			continue
		}
		if k.State == store.KeyStateRejected || !Valid(k, r.now) {
			continue
		}
		n++
		if k == r.base || Proven(k) || !k.LastSeen.Before(r.tok) || r.replacing(k) {
			continue
		}
		if out == nil || cmp.Or(k.LastSeen.Compare(out.LastSeen), cmp.Compare(k.KeyID, out.KeyID)) < 0 {
			out = k
		}
	}
	if n >= MaxKeys {
		if out == nil {
			return false
		}
		r.drop(out, n)
	}
	if old >= MaxOldKeys && oldest != nil {
		r.drop(oldest, old)
	}
	return true
}

// drop removes k, one of n keys, with its pending key change.
func (r *reply) drop(k *store.Key, n int) {
	delete(r.rem.Keys, k.KeyID)
	r.st.Pending = slices.DeleteFunc(r.st.Pending, func(pc store.PendingChange) bool {
		return pc.Address == r.rem.Address && pc.Kind == store.PendingKeyChange && pc.New == k.KeyID
	})
	r.add(k.KeyID, Dropped, "makes room for a new key: %d keys held", n)
}

// replacing reports whether a pending key change waits to replace k.
func (r *reply) replacing(k *store.Key) bool {
	return slices.ContainsFunc(r.st.Pending, func(pc store.PendingChange) bool {
		return pc.Address == r.rem.Address && pc.Kind == store.PendingKeyChange && pc.Old == k.KeyID
	})
}

// knownKey applies a line for a keyid rem already has.
func (r *reply) knownKey(k *store.Key, pk replies.ParsedKey) bool {
	rem := r.rem
	if !r.tok.After(k.LastSeen) {
		r.add(k.KeyID, Ignored, "replay: token time not after last seen %s", k.LastSeen.Format(time.RFC3339))
		return false
	}
	if k.State == store.KeyStateRejected {
		r.seen(k)
		r.add(k.KeyID, Rejected, "key rejected by the operator")
		return true
	}
	if why := nickProblem(r.st, rem, pk.Nick); why != "" {
		// the pins aren't touched: this line doesn't match them.  A
		// quarantined key that this line names with its own nick still
		// counts a sighting and stays seen, or a key change that comes
		// with a nick change waiting for the operator would never get its
		// second sighting, and the key would stop being pinged.
		seen := k.State == store.KeyStateQuarantined && k.Nick == pk.Nick
		if seen {
			r.seen(k)
		}
		pc := r.pend(store.PendingNickChange, rem.Nick, pk.Nick)
		if pc.Rejected {
			r.add(k.KeyID, Rejected, "nick change to %s was rejected by the operator", pk.Nick)
		} else {
			r.add(k.KeyID, Quarantined, "%s", why)
		}
		return seen // else LastSeen stays, and a replay would look alive too
	}
	// The keyid covers only the public key: whoever saw a request can list
	// it with any dates, version and caps.  So another line than the stored
	// one counts when a second reply says the same.
	if line := pk.String(); line != keyLine(pk.Nick, k) && (k.NewLine != line || r.tok.Before(k.NewLineAt.Add(SightingGap))) {
		r.add(k.KeyID, Quarantined, "not the stored line, waiting for a second reply: %s", line)
		if k.NewLine == line || !r.tok.After(k.NewLineAt) {
			return false // a replay would look alive too
		}
		k.NewLine, k.NewLineAt = line, r.tok
		return true
	}
	if !r.tok.Before(k.NewLineAt) {
		k.NewLine, k.NewLineAt = "", time.Time{}
	}
	r.pin(pk.Nick)
	if k.Sightings > 1 && k.MinExpires.IsZero() { // the first ones to stand that long; others may be forged
		k.MinCreated, k.MinExpires = k.Created, k.Expires
	}
	r.seen(k)
	if pk.String() != keyLine(pk.Nick, k) {
		k.Sightings = 1 // of the new line
	}
	k.Nick, k.Address, k.Version, k.Caps, k.Created, k.Expires = pk.Nick, pk.Address, pk.Version, pk.Caps, pk.Created, pk.Expires
	if k.State == store.KeyStateQuarantined {
		if activate(r.st, rem, k) {
			r.add(k.KeyID, Accepted, "quarantine lifted")
		} else {
			r.add(k.KeyID, Quarantined, "seen again (%d sightings), waiting for the pending change", k.Sightings)
		}
		return true
	}
	r.add(k.KeyID, Seen, "")
	return true
}

// keyLine is what is stored for k, as a line under nick.
func keyLine(nick string, k *store.Key) string {
	return replies.SummaryLine{Nick: nick, Address: k.Address, KeyID: k.KeyID,
		Version: k.Version, Caps: k.Caps, Created: k.Created, Expires: k.Expires}.String()
}

// seen records a sighting of k: one per token at least SightingGap after
// the last counted one (§9.2, "distinct tokens >= 30 min apart").
func (r *reply) seen(k *store.Key) {
	if k.SightedAt.IsZero() { // state written before SightedAt
		k.SightedAt = k.LastSeen
		if k.Sightings <= 1 {
			k.SightedAt = k.FirstSeen
		}
	}
	sighting(&k.Sightings, &k.SightedAt, r.tok)
	if r.tok.After(k.LastSeen) {
		k.LastSeen = r.tok
	}
	if r.received.After(k.LastReceived) {
		k.LastReceived = r.received
	}
}

// pin pins nick as rem's nick if rem is unpinned (TOFU).  If it is the
// pinned one, the nick changes earlier replies asked for are over.  The
// caller checked nickProblem.
func (r *reply) pin(nick string) {
	if r.rem.Nick == "" {
		r.rem.Nick = nick
		r.add("", Accepted, "nick %s pinned", nick)
		return
	}
	r.st.Pending = slices.DeleteFunc(r.st.Pending, func(pc store.PendingChange) bool {
		over := pc.Address == r.rem.Address && pc.Kind == store.PendingNickChange && !pc.Rejected && !r.tok.Before(pc.LastSeen)
		if over {
			r.add("", Dropped, "nick change to %s: the remailer still calls itself %s", pc.New, nick)
		}
		return over
	})
}

// rotationBase returns the key a new key of rem is judged against (§9.2):
// the publishable key; before any key of rem was proven (a new remailer
// whose first ping hasn't come back yet), Current.  An unproven key never
// stands in for a proven one, so a forged key that got in as a rotation
// can't hold back the next real key.  Nor does an old key whose dates
// somebody else made valid again, once a newer proven one has expired.
func rotationBase(rem *store.Remailer, now time.Time, requireProof bool) *store.Key {
	if k := Publishable(rem, now, requireProof); k != nil {
		if newest := newestProven(rem); older(k, newest) && !Valid(newest, now) {
			return nil
		}
		return k
	}
	for _, k := range rem.Keys {
		if Proven(k) {
			return nil
		}
	}
	return Current(rem, now)
}

// rotationProblem returns why a new key with this created date isn't a normal
// rotation (§9.2), or "".  cur is rotationBase(rem, now, requireProof).
func rotationProblem(cur *store.Key, created civil.Date, now time.Time, window time.Duration) string {
	if cur == nil {
		return ""
	}
	curCreated, curExpires := minDates(cur)
	if created.Before(curCreated) {
		return fmt.Sprintf("created %s before the current key %s (%s)", created, cur.KeyID, curCreated)
	}
	if left := curExpires.End().Sub(now); left > window {
		return fmt.Sprintf("current key %s is valid for another %s", cur.KeyID, left.Round(time.Minute))
	}
	return ""
}

// minDates returns the dates of the first line of k that stood for two sightings
// (knownKey), or the present ones if they are earlier.  A rotation is judged by them: once the
// remailer lists its next key, nobody contradicts who lists the old one with
// later dates, to keep out the next.
func minDates(k *store.Key) (created, expires civil.Date) {
	created, expires = k.Created, k.Expires
	if !k.MinCreated.IsZero() && k.MinCreated.Before(created) {
		created = k.MinCreated
	}
	if !k.MinExpires.IsZero() && k.MinExpires.Before(expires) {
		expires = k.MinExpires
	}
	return created, expires
}

// pend finds or adds the pending change kind old -> new for rem and records
// when it was seen.  Key changes record that on the key instead.  With
// MaxChanges open nick changes, a new one takes the place of the
// one last seen longest ago, in a reply to an older request; if there is
// none, it isn't stored.
func (r *reply) pend(kind, old, new string) *store.PendingChange {
	n, out := 0, -1
	for i := range r.st.Pending {
		pc := &r.st.Pending[i]
		if pc.Address != r.rem.Address || pc.Kind != kind {
			continue
		}
		if pc.New != new {
			if !pc.Rejected {
				n++
				if pc.LastSeen.Before(r.tok) && (out < 0 || pc.LastSeen.Before(r.st.Pending[out].LastSeen)) {
					out = i
				}
			}
			continue
		}
		if kind != store.PendingKeyChange && r.tok.After(pc.LastSeen) {
			pc.LastSeen = r.tok
		}
		return pc
	}
	pc := store.PendingChange{Address: r.rem.Address, Kind: kind, Old: old, New: new, Since: r.now}
	if kind != store.PendingKeyChange {
		pc.LastSeen = r.tok
		if n >= MaxChanges {
			if out < 0 {
				return &pc
			}
			r.st.Pending = slices.Delete(r.st.Pending, out, out+1)
		}
	}
	r.st.Pending = append(r.st.Pending, pc)
	return &r.st.Pending[len(r.st.Pending)-1]
}

// suggest records a Suggestion for addr unless it is known (§9.3).  One
// per source and reason; a new one updates the time.  Each address counts
// once per reply, and no new address is added while MaxSuggestions are
// held: a reply of up to 1 MiB could list thousands.
func (r *reply) suggest(addr, reason string) {
	if findRemailer(r.st, addr) != nil {
		return
	}
	addr = canonAddress(addr)
	if r.suggested[addr] {
		return
	}
	if r.suggested == nil {
		r.suggested = map[string]bool{}
	}
	r.suggested[addr] = true
	if r.st.Prospective[addr] == nil && len(r.st.Prospective) >= MaxSuggestions {
		r.dropped++
		return
	}
	s := store.Suggestion{Time: r.now, Reason: reason, Source: source(r.rem)}
	if r.st.Prospective == nil {
		r.st.Prospective = map[string][]store.Suggestion{}
	}
	list := r.st.Prospective[addr]
	i := slices.IndexFunc(list, func(o store.Suggestion) bool { return o.Source == s.Source && o.Reason == s.Reason })
	if i >= 0 {
		list[i].Time = s.Time
	} else {
		r.st.Prospective[addr] = append(list, s)
	}
	r.res = append(r.res, Result{Address: addr, Decision: Suggested, Reason: reason})
}

// ApplyConfReply applies a remailer-conf reply that came back on a token
// for rem.  A conf for another address changes nothing; for one with a nick
// that isn't acceptable, only the nick is kept, as a PendingChange (§9.2).
// Supported lines for unknown addresses become Suggestions (§9.3).
func ApplyConfReply(st *store.State, rem *store.Remailer, conf *replies.ConfReply, tok, received, now time.Time, cfg config.Keys) []Result {
	r := &reply{st: st, rem: rem, tok: tok.UTC(), received: received.UTC(), now: now.UTC(), cfg: cfg}
	if conf == nil {
		return nil
	}
	if rem.Conf != nil && !r.tok.After(rem.Conf.LastUpdate) {
		r.add("", Ignored, "conf replay: token time not after last update %s", rem.Conf.LastUpdate.Format(time.RFC3339))
		return r.res
	}
	if !replies.ValidName(conf.Nick) || !replies.ValidAddress(conf.Address) {
		r.add("", Rejected, "bad nick or address in conf")
		return r.res
	}
	if !r.conf(conf) {
		return r.res
	}
	if RestoreTTL(rem) {
		r.add("", Accepted, "remailer is alive again")
	}
	// after r.conf, so a nick pinned by this conf names the source
	for _, s := range conf.Supported {
		if !SameAddress(s.Address, rem.Address) {
			r.suggest(s.Address, "supported by "+source(rem))
		}
	}
	r.addDropped()
	return r.res
}

// addDropped reports the addresses suggest left out, in one result.
func (r *reply) addDropped() {
	if r.dropped > 0 {
		r.add("", Ignored, "%d more addresses not suggested: %d suggestions held already", r.dropped, MaxSuggestions)
	}
}

// conf stores conf, or remembers it as NewConf, and reports whether it did.
// One for another address changes nothing: the remailer is its address, and
// a new one is a new remailer, for the operator to add.  Another nick is
// quarantined.
func (r *reply) conf(conf *replies.ConfReply) bool {
	rem := r.rem
	if !SameAddress(conf.Address, rem.Address) {
		r.add("", Rejected, "conf names another address: %s", conf.Address)
		return false
	}
	if why := nickProblem(r.st, rem, conf.Nick); why != "" {
		pc := r.pend(store.PendingNickChange, rem.Nick, conf.Nick)
		if pc.Rejected {
			r.add("", Rejected, "nick change to %s was rejected by the operator", conf.Nick)
		} else {
			r.add("", Quarantined, "conf: %s", why)
		}
		return false
	}
	r.pin(conf.Nick)
	c := &store.Conf{Nick: conf.Nick, Type: conf.Type, Caps: conf.Caps, LastUpdate: r.tok, Received: r.received}
	if rem.Conf != nil {
		c.DontExpire = rem.Conf.DontExpire
		// As for a key line: other caps count when a second reply says the same.
		if n := rem.NewConf; c.Caps != rem.Conf.Caps && (n == nil || n.Caps != c.Caps || r.tok.Before(n.LastUpdate.Add(SightingGap))) {
			r.add("", Quarantined, "conf: not the stored options, waiting for a second reply: %s", c.Caps)
			if n != nil && (n.Caps == c.Caps || !r.tok.After(n.LastUpdate)) {
				return false // a replay would look alive too
			}
			rem.NewConf = c
			return true
		}
	}
	if rem.NewConf != nil && !r.tok.Before(rem.NewConf.LastUpdate) {
		rem.NewConf = nil
	}
	rem.Conf = c
	r.add("", Accepted, "conf")
	return true
}

// sighting counts tok as a new sighting if it is at least SightingGap after
// the last counted one, *at.  The gap is not measured from the last reply:
// a remailer asked more often than every SightingGap would never get a
// second sighting (seen on the testnet, 2026-10-29).
func sighting(n *int, at *time.Time, tok time.Time) {
	if !tok.Before(at.Add(SightingGap)) {
		*n++
		*at = tok
	}
}
