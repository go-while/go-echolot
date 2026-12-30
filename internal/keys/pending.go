package keys

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-while/go-echolot/internal/config"
	"github.com/go-while/go-echolot/internal/store"
)

// pendingKey reports whether a pending key change waits for keyid.
func pendingKey(st *store.State, rem *store.Remailer, keyid string) bool {
	return slices.ContainsFunc(st.Pending, func(pc store.PendingChange) bool {
		return pc.Address == rem.Address && pc.Kind == store.PendingKeyChange && pc.New == keyid
	})
}

// activate makes a quarantined key active when nothing holds it back: its
// nick is the pinned one (an unpinned remailer is pinned to it if that is
// acceptable) and no pending key change waits for it.
func activate(st *store.State, rem *store.Remailer, k *store.Key) bool {
	switch k.State {
	case store.KeyStateActive:
		return true
	case store.KeyStateRejected:
		return false
	}
	if rem.Nick == "" && nickProblem(st, rem, k.Nick) == "" {
		rem.Nick = k.Nick
	}
	if k.Nick != rem.Nick || pendingKey(st, rem, k.KeyID) {
		return false
	}
	k.State = store.KeyStateActive
	return true
}

// removePending removes st.Pending[i].
func removePending(st *store.State, i int) store.PendingChange {
	pc := st.Pending[i]
	st.Pending = slices.Delete(st.Pending, i, i+1)
	return pc
}

// ResolvePending applies the pending key changes whose quarantine is over
// (§9.2): cfg.Quarantine has passed since Since, or since the old key was
// last seen if that is later, and the new key was seen in at least
// cfg.MinSightings replies, the last one after the old key.  Nick changes
// wait for the operator.  Changes made stale by another change are dropped.
// Then the old keys of applied key changes are retired (replaceOld).
func ResolvePending(st *store.State, now time.Time, cfg config.Keys) []Result {
	var res []Result
	for i := 0; i < len(st.Pending); {
		pc := &st.Pending[i]
		r := Result{Address: pc.Address}
		if pc.Kind == store.PendingKeyChange {
			r.KeyID = pc.New
		}
		d, why := resolve(st, pc, now, cfg)
		r.Decision, r.Reason = d, why
		switch d {
		case Applied:
			c := removePending(st, i)
			r.Reason = applyChange(st, c)
		case Dropped:
			removePending(st, i)
		default:
			i++
		}
		if d != "" {
			res = append(res, r)
		}
	}
	return append(res, replaceOld(st, cfg)...)
}

// replaceOld retires the old keys of applied key changes (Key.Replaces)
// whose new key is active and proven (or proof isn't required): the
// remailer stopped listing the old key, so pings to it would only be
// lost.  Until then the old key stays published, so a forged key that
// got through the quarantine but never answers a ping doesn't take the
// remailer out of the keyring (§9.2).
func replaceOld(st *store.State, cfg config.Keys) []Result {
	var res []Result
	for _, addr := range slices.Sorted(maps.Keys(st.Remailers)) {
		rem := st.Remailers[addr]
		for _, k := range sortedKeys(rem) {
			if k.Replaces == "" || k.State != store.KeyStateActive || cfg.RequireProof && !Proven(k) {
				continue
			}
			if old := rem.Keys[k.Replaces]; old != nil && (old.State == store.KeyStateActive || old.State == store.KeyStateQuarantined) {
				old.State = store.KeyStateReplaced
				res = append(res, Result{Address: rem.Address, KeyID: old.KeyID, Decision: Replaced, Reason: "replaced by " + k.KeyID})
			}
			k.Replaces = ""
		}
	}
	return res
}

// resolve decides what ResolvePending does with pc.
func resolve(st *store.State, pc *store.PendingChange, now time.Time, cfg config.Keys) (Decision, string) {
	if pc.Rejected {
		return "", ""
	}
	rem := st.Remailers[pc.Address]
	if rem == nil {
		return Dropped, "remailer is gone"
	}
	switch pc.Kind {
	case store.PendingKeyChange:
	case store.PendingNickChange:
		if pc.Old != rem.Nick {
			return Dropped, fmt.Sprintf("pinned nick is now %q", rem.Nick)
		}
		// Clients choose remailers by nick, and a ping that comes back
		// proves a key, not a nick.
		return Waiting, "operator only"
	default:
		return Dropped, "unknown kind " + pc.Kind
	}
	k := rem.Keys[pc.New]
	if k == nil || k.State == store.KeyStateRejected {
		return Dropped, "key is gone or rejected"
	}
	since := pc.Since
	if old := rem.Keys[pc.Old]; old != nil {
		if !k.LastSeen.After(old.LastSeen) {
			return Waiting, fmt.Sprintf("old key %s seen again", pc.Old)
		}
		if old.LastSeen.After(since) {
			// Not the end of the change: whoever saw a request can list the old key.
			since = old.LastSeen
		}
	}
	switch {
	case now.Sub(since) < cfg.Quarantine:
		return Waiting, fmt.Sprintf("in quarantine until %s", since.Add(cfg.Quarantine).Format(time.RFC3339))
	case k.Sightings < cfg.MinSightings:
		return Waiting, fmt.Sprintf("%d of %d sightings", k.Sightings, cfg.MinSightings)
	}
	return Applied, ""
}

// applyChange carries out a pending change that was removed from st.Pending and
// returns a reason for the log.
func applyChange(st *store.State, pc store.PendingChange) string {
	rem := st.Remailers[pc.Address]
	switch pc.Kind {
	case store.PendingKeyChange:
		k := rem.Keys[pc.New]
		if k == nil {
			return "key is gone"
		}
		if k.State == store.KeyStateRejected {
			k.State = store.KeyStateQuarantined
		}
		if pc.Old != pc.New {
			k.Replaces = pc.Old // done in replaceOld once k is proven
		}
		if !activate(st, rem, k) {
			return "key " + pc.New + " still waits for a nick change"
		}
		return "key " + pc.New + " is active"
	case store.PendingNickChange:
		applyNick(st, rem, pc.New)
		return fmt.Sprintf("nick %q -> %s", pc.Old, pc.New)
	}
	return ""
}

// applyNick pins nick to rem.  Active keys with the old nick take the new
// one, as yamn writes its name from its config into key.txt at startup;
// quarantined keys with the new nick become active unless a key change
// holds them.  The stored conf names the old nick, so it is dropped until
// the next conf reply, which the daemon asks for at once.
func applyNick(st *store.State, rem *store.Remailer, nick string) {
	old := rem.Nick
	rem.Nick = nick
	for _, k := range sortedKeys(rem) {
		switch {
		case k.State == store.KeyStateActive && old != "" && k.Nick == old:
			k.Nick = nick
		case k.State == store.KeyStateQuarantined && k.Nick == nick:
			activate(st, rem, k)
		}
	}
	rem.Conf = nil
}

func sortedKeys(rem *store.Remailer) []*store.Key {
	ks := make([]*store.Key, 0, len(rem.Keys))
	for _, k := range rem.Keys {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b *store.Key) int { return cmp.Compare(a.KeyID, b.KeyID) })
	return ks
}

// kindOrder is the order approvals are applied in: a nick first, so a key
// approved with it can become active.
var kindOrder = map[string]int{store.PendingNickChange: 0, store.PendingKeyChange: 1}

// matching returns the indexes of rem's pending changes that what names:
// "" for all, a kind ("key", "nick"), or the new keyid or nick.
func matching(st *store.State, rem *store.Remailer, what string) []int {
	var idx []int
	for i, pc := range st.Pending {
		if pc.Address == rem.Address && (what == "" || what == pc.Kind || names(rem, pc, what)) {
			idx = append(idx, i)
		}
	}
	return idx
}

// names reports whether what is pc's new keyid or nick.  Whoever answers a
// request chooses the nick, so one that reads "key", "nick" or as the keyid
// of a key of rem can't be named.
func names(rem *store.Remailer, pc store.PendingChange, what string) bool {
	_, kind := kindOrder[what]
	return what == pc.New && (pc.Kind == store.PendingKeyChange || !kind && rem.Keys[what] == nil)
}

// Approve applies the pending changes of address that what names ("" for
// all, a kind, or the new keyid or nick) at once (the CLI's approve).  One
// the operator rejected, or whose key was rejected, must be named by its
// keyid or nick.  With no pending change, a keyid of a quarantined or
// rejected key makes that key active.  A nick pinned to another remailer
// can't be approved; nothing is changed then.
func Approve(st *store.State, address, what string, now time.Time) ([]Result, error) {
	rem := findRemailer(st, address)
	if rem == nil {
		return nil, fmt.Errorf("unknown remailer %s", address)
	}
	idx := slices.DeleteFunc(matching(st, rem, what), func(i int) bool {
		pc := st.Pending[i]
		k := rem.Keys[pc.New]
		return !names(rem, pc, what) && (pc.Rejected || pc.Kind == store.PendingKeyChange && k != nil && k.State == store.KeyStateRejected)
	})
	if len(idx) == 0 {
		k := rem.Keys[what]
		if k == nil || k.State == store.KeyStateActive {
			return nil, fmt.Errorf("nothing to approve for %s", strings.TrimSpace(rem.Address+" "+what))
		}
		if k.Nick != rem.Nick && nickProblem(st, rem, k.Nick) != "" {
			return nil, fmt.Errorf("key %s has nick %s, not the pinned nick %q: approve the nick first", k.KeyID, k.Nick, rem.Nick)
		}
		k.State = store.KeyStateQuarantined
		activate(st, rem, k)
		return []Result{{Address: rem.Address, KeyID: k.KeyID, Decision: Accepted, Reason: "approved by the operator"}}, nil
	}
	changes := make([]store.PendingChange, len(idx))
	for j, i := range idx {
		changes[j] = st.Pending[i]
	}
	slices.SortStableFunc(changes, func(a, b store.PendingChange) int { return cmp.Compare(kindOrder[a.Kind], kindOrder[b.Kind]) })
	for _, pc := range changes {
		if pc.Kind != store.PendingNickChange {
			continue
		}
		if o := nickOwner(st, pc.New, rem); o != nil {
			return nil, fmt.Errorf("nick %s is pinned to %s: change that first", pc.New, o.Address)
		}
	}
	// remove them all, then apply in kindOrder
	for j := len(idx) - 1; j >= 0; j-- {
		removePending(st, idx[j])
	}
	var res []Result
	for _, pc := range changes {
		r := Result{Address: rem.Address, Decision: Accepted}
		if pc.Kind == store.PendingKeyChange {
			r.KeyID = pc.New
		}
		r.Reason = "approved by the operator: " + applyChange(st, pc)
		res = append(res, r)
	}
	return res, nil
}

// Reject rejects the pending changes of address that what names, as
// Approve (the CLI's reject).  A rejected key change marks the key
// rejected and drops the change.  A rejected nick change is
// kept with Rejected set, so the same change isn't quarantined again, and
// quarantined keys with that nick are forgotten: one may be the remailer's
// next key, which whoever saw a request listed under that nick.  With no
// pending change, a keyid rejects that key, also an active one.
func Reject(st *store.State, address, what string, now time.Time) ([]Result, error) {
	rem := findRemailer(st, address)
	if rem == nil {
		return nil, fmt.Errorf("unknown remailer %s", address)
	}
	var idx []int
	for _, i := range matching(st, rem, what) {
		if !st.Pending[i].Rejected {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		k := rem.Keys[what]
		if k == nil || k.State == store.KeyStateRejected {
			return nil, fmt.Errorf("nothing to reject for %s", strings.TrimSpace(rem.Address+" "+what))
		}
		k.State = store.KeyStateRejected
		return []Result{{Address: rem.Address, KeyID: k.KeyID, Decision: Rejected, Reason: "rejected by the operator"}}, nil
	}
	var res []Result
	for j := len(idx) - 1; j >= 0; j-- {
		pc := &st.Pending[idx[j]]
		r := Result{Address: rem.Address, Decision: Rejected, Reason: "rejected by the operator: " + pc.Kind + " " + pc.New}
		switch pc.Kind {
		case store.PendingKeyChange:
			r.KeyID = pc.New
			if k := rem.Keys[pc.New]; k != nil {
				k.State = store.KeyStateRejected
			}
			removePending(st, idx[j])
		case store.PendingNickChange:
			pc.Rejected = true
			for _, k := range sortedKeys(rem) {
				if k.State == store.KeyStateQuarantined && k.Nick == pc.New {
					delete(rem.Keys, k.KeyID)
				}
			}
		default:
			pc.Rejected = true
		}
		res = append(res, r)
	}
	// A key forgotten above has no change to wait for.
	st.Pending = slices.DeleteFunc(st.Pending, func(pc store.PendingChange) bool {
		return pc.Address == rem.Address && pc.Kind == store.PendingKeyChange && rem.Keys[pc.New] == nil
	})
	slices.Reverse(res)
	return res, nil
}
