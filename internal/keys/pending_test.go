package keys

import (
	"strings"
	"testing"
	"time"

	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/store"
)

// applyAt applies a key reply with token time tok, processed at at.
func applyAt(st *store.State, addr string, tok, at time.Time, lines ...string) []Result {
	var ks []replies.ParsedKey
	for _, l := range lines {
		ks = append(ks, pk(l))
	}
	return ApplyKeyReply(st, st.Remailers[addr], ks, tok, tok.Add(5*time.Minute), at, cfg)
}

const victorNextID = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"

func TestResolvePendingKey(t *testing.T) {
	// victor's key has 8 days left; the new one is quarantined at now
	setup := func() *store.State {
		st := pinned(now.Add(-3 * time.Hour))
		applyAt(st, "yamn@virebent.art", now.Add(-time.Hour), now, victorNext)
		return st
	}
	victor := func(st *store.State) *store.Key { return st.Remailers["yamn@virebent.art"].Keys[victorNextID] }

	st := setup()
	if res := ResolvePending(st, now.Add(23*time.Hour), cfg); !hasResult(res, victorNextID, Waiting, "in quarantine until") {
		t.Errorf("too early: %v", res)
	}
	if res := ResolvePending(st, now.Add(25*time.Hour), cfg); !hasResult(res, victorNextID, Waiting, "1 of 2 sightings") {
		t.Errorf("one sighting: %v", res)
	}
	// a second sighting; then the old key is seen again
	applyAt(st, "yamn@virebent.art", now.Add(time.Hour), now.Add(time.Hour), victorNext)
	applyAt(st, "yamn@virebent.art", now.Add(2*time.Hour), now.Add(2*time.Hour), victorLine)
	if res := ResolvePending(st, now.Add(25*time.Hour), cfg); !hasResult(res, victorNextID, Waiting, "old key dd34d8b7f010229bb790a2402c9ffe65 seen again") {
		t.Errorf("old seen: %v", res)
	}
	// the new one after it: the quarantine starts again from the old one
	applyAt(st, "yamn@virebent.art", now.Add(3*time.Hour), now.Add(3*time.Hour), victorNext)
	if res := ResolvePending(st, now.Add(26*time.Hour-time.Second), cfg); !hasResult(res, victorNextID, Waiting, "in quarantine until 2026-10-23T14:00:00Z") {
		t.Errorf("quarantine not started again: %v", res)
	}
	if victor(st).State != store.KeyStateQuarantined || len(st.Pending) != 1 {
		t.Error("applied")
	}
	pauses := &st.Remailers["yamn@virebent.art"].Pauses
	pauses.Add(now.Add(4*time.Hour), now.Add(24*time.Hour)) // the old key couldn't answer in it
	if res := ResolvePending(st, now.Add(26*time.Hour), cfg); !hasResult(res, victorNextID, Waiting, "in quarantine until 2026-10-24T10:00:00Z") {
		t.Errorf("the pause counted: %v", res)
	}
	*pauses = nil
	if res := ResolvePending(st, now.Add(26*time.Hour), cfg); !hasResult(res, victorNextID, Applied, "is active") {
		t.Errorf("one reply with the old key held the change back: %v", res)
	}

	// the old key in a reply to a request sent before the change doesn't count
	st = setup()
	applyAt(st, "yamn@virebent.art", now.Add(-30*time.Minute), now.Add(time.Minute), victorLine)
	applyAt(st, "yamn@virebent.art", now.Add(time.Hour), now.Add(time.Hour), victorNext)
	res := ResolvePending(st, now.Add(25*time.Hour), cfg)
	if !hasResult(res, victorNextID, Applied, "is active") || victor(st).State != store.KeyStateActive || len(st.Pending) != 0 {
		t.Fatalf("success: %v %v", res, st.Pending)
	}
	// published once proven, as the newest
	rem := st.Remailers["yamn@virebent.art"]
	SetProven(rem.Keys["dd34d8b7f010229bb790a2402c9ffe65"], now)
	if k := Publishable(rem, now.Add(25*time.Hour), true); k == nil || k.KeyID != "dd34d8b7f010229bb790a2402c9ffe65" {
		t.Errorf("published %v before proof", k)
	}
	SetProven(victor(st), now.Add(2*time.Hour))
	if k := Publishable(rem, now.Add(25*time.Hour), true); k == nil || k.KeyID != victorNextID {
		t.Errorf("published %v", k)
	}
	// also when somebody lists the old one again
	applyAt(st, "yamn@virebent.art", now.Add(3*time.Hour), now.Add(3*time.Hour), victorLine)
	if k := Publishable(rem, now.Add(25*time.Hour), true); k == nil || k.KeyID != victorNextID {
		t.Errorf("published after the old key was listed again: %v", k)
	}

	// a rejected or deleted key drops the change
	st = setup()
	victor(st).State = store.KeyStateRejected
	if res := ResolvePending(st, now.Add(time.Hour), cfg); !hasResult(res, victorNextID, Dropped, "rejected") || len(st.Pending) != 0 {
		t.Errorf("rejected: %v", res)
	}
	st = setup()
	delete(st.Remailers, "yamn@virebent.art")
	if res := ResolvePending(st, now.Add(time.Hour), cfg); !hasResult(res, victorNextID, Dropped, "remailer is gone") || len(st.Pending) != 0 {
		t.Errorf("gone: %v", res)
	}
}

// TestChangeOver: a new key doesn't wait out the quarantine once nothing
// makes it unexpected any more, whatever else is listed.
func TestChangeOver(t *testing.T) {
	const forged = "yamn yamn@mixmin.net fa4efa4efa4efa4efa4efa4efa4efa4e 4:0.2.7 E 2026-10-22 2027-10-22"
	check := func(what string, st *store.State, at time.Time, id string, want Decision) {
		t.Helper()
		if res := ResolvePending(st, at, cfg); !hasResult(res, id, want, "") {
			t.Errorf("%s: %v, want %s", what, res, want)
		}
	}
	id := pk(yamnNext).KeyID

	// Somebody listed the next key first, with a wrong created date.
	st := pinned(now.Add(-6 * time.Hour))
	apply(st, "yamn@mixmin.net", now.Add(-5*time.Hour), strings.Replace(yamnNext, "2026-10-22", "2026-10-01", 1))
	apply(st, "yamn@mixmin.net", now.Add(-3*time.Hour), yamnLine, yamnNext)
	check("created before the current key", st, now, id, Waiting)
	apply(st, "yamn@mixmin.net", now.Add(-time.Hour), yamnLine, yamnNext)
	check("the date was corrected by two replies", st, now, id, Applied)

	// Only a key that never answered a ping stands against it.
	st = newState()
	rem := st.Remailers["yamn@mixmin.net"]
	apply(st, rem.Address, now.Add(-3*time.Hour), forged)
	apply(st, rem.Address, now.Add(-2*time.Hour), yamnNext)
	check("not proven either", st, now, id, Waiting)
	SetProven(rem.Keys[id], now)
	apply(st, rem.Address, now.Add(-time.Hour), forged)
	check("proven, the other one not", st, now, id, Applied)
	if k := Publishable(rem, now, true); k == nil || k.KeyID != id {
		t.Errorf("published %v", k)
	}

	// The old key, still listed, has less than 72 h left.
	st = pinned(now.Add(-3 * time.Hour))
	end := date("2026-10-31").End()
	for _, at := range []time.Time{now, end.Add(-73 * time.Hour), end.Add(-72 * time.Hour)} {
		applyAt(st, "yamn@virebent.art", at, at, victorLine, victorNext)
		want := Waiting
		if at.Equal(end.Add(-72 * time.Hour)) {
			want = Applied
		}
		check("both listed, "+end.Sub(at).String()+" before the old one ends", st, at, victorNextID, want)
	}
}

// TestResolvePendingNick: only the operator changes a nick, however often
// and long replies ask for it.
func TestResolvePendingNick(t *testing.T) {
	// yamn@mixmin.net renames itself to mixmin with its next key, inside
	// the rotation window: only the nick waits
	const line = "mixmin yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05"
	st := pinned(now.Add(-3 * time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	rem.Conf = &store.Conf{Nick: "yamn", LastUpdate: now}
	for h := range 48 {
		applyAt(st, rem.Address, now.Add(time.Duration(h)*time.Hour), now.Add(time.Duration(h)*time.Hour), line)
	}
	if res := ResolvePending(st, now.Add(48*time.Hour), cfg); !hasResult(res, "", Waiting, "operator only") || rem.Nick != "yamn" || rem.Conf == nil {
		t.Errorf("%v, nick %s", res, rem.Nick)
	}
	res, err := Approve(st, rem.Address, "mixmin", now.Add(48*time.Hour))
	if err != nil || !hasResult(res, "", Accepted, `nick "yamn" -> mixmin`) || rem.Nick != "mixmin" || len(st.Pending) != 0 {
		t.Fatalf("%v %v %v", res, err, st.Pending)
	}
	if k := rem.Keys["5f1e0d2c3b4a59687766554433221100"]; k.State != store.KeyStateActive {
		t.Errorf("new key %+v", k)
	}
	if k := rem.Keys["47c15db37d0d840b1f5ad4274384be22"]; k.Nick != "mixmin" || k.State != store.KeyStateActive {
		t.Errorf("old key %+v", k)
	}
	if rem.Conf != nil {
		t.Error("conf with the old nick kept")
	}

	// stale: the pinned nick changed meanwhile
	st = pinned(now.Add(-3 * time.Hour))
	applyAt(st, "yamn@mixmin.net", now.Add(-time.Hour), now,
		"mixmin yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05")
	st.Remailers["yamn@mixmin.net"].Nick = "other"
	if res := ResolvePending(st, now.Add(48*time.Hour), cfg); !hasResult(res, "", Dropped, "pinned nick is now") || len(st.Pending) != 0 {
		t.Errorf("stale: %v", res)
	}
}

func TestApprove(t *testing.T) {
	st := pinned(now.Add(-3 * time.Hour))
	applyAt(st, "yamn@virebent.art", now.Add(-time.Hour), now, victorNext)
	res, err := Approve(st, "yamn@VIREBENT.art", victorNextID, now)
	if err != nil || !hasResult(res, victorNextID, Accepted, "approved by the operator: key") ||
		st.Remailers["yamn@virebent.art"].Keys[victorNextID].State != store.KeyStateActive || len(st.Pending) != 0 {
		t.Fatalf("%v %v", res, err)
	}

	// nick and key at once: yamn4 renames to mix4 with a key 14 days early
	const line = "mix4 yamn4@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 M 2026-10-22 2026-11-05"
	st = pinned(now.Add(-3 * time.Hour))
	rem := st.Remailers["yamn4@mixmin.net"]
	applyAt(st, rem.Address, now.Add(-time.Hour), now, line)
	if len(st.Pending) != 2 {
		t.Fatalf("%v", st.Pending)
	}
	// not without a name, nor by the kind: the operator may not have seen all
	for _, what := range []string{"", "key", "nick"} {
		if res, err := Approve(st, rem.Address, what, now); err == nil || len(st.Pending) != 2 {
			t.Fatalf("approve %q: %v", what, res)
		}
	}
	if _, err := Approve(st, rem.Address, "5f1e0d2c3b4a59687766554433221100", now); err != nil {
		t.Fatal(err)
	}
	if k := rem.Keys["5f1e0d2c3b4a59687766554433221100"]; k.State != store.KeyStateQuarantined {
		t.Errorf("active before its nick: %+v", k)
	}
	if _, err := Approve(st, rem.Address, "mix4", now); err != nil {
		t.Fatal(err)
	}
	if k := rem.Keys["5f1e0d2c3b4a59687766554433221100"]; k.State != store.KeyStateActive || rem.Nick != "mix4" || len(st.Pending) != 0 {
		t.Errorf("after the nick: %+v %v", k, st.Pending)
	}

	// a nick can read as a kind of change
	st = pinned(now.Add(-3 * time.Hour))
	rem = st.Remailers["yamn4@mixmin.net"]
	ApplyConfReply(st, rem, conf("key", "yamn4@mixmin.net"), now.Add(-time.Hour), now, now, cfg)
	if _, err := Approve(st, rem.Address, "key", now); err != nil || rem.Nick != "key" {
		t.Errorf("nick key: %v, nick %s", err, rem.Nick)
	}

	// a taken nick can't be approved
	st = pinned(now.Add(-3 * time.Hour))
	rem = st.Remailers["yamn4@mixmin.net"]
	ApplyConfReply(st, rem, conf("yamn", "yamn4@mixmin.net"), now.Add(-time.Hour), now, now, cfg)
	if _, err := Approve(st, rem.Address, "yamn", now); err == nil || !strings.Contains(err.Error(), "pinned to yamn@mixmin.net") || rem.Nick != "yamn4" {
		t.Errorf("taken: %v", err)
	}
	if len(st.Pending) != 1 {
		t.Errorf("pending changed: %v", st.Pending)
	}

	// nor one that mlist2.txt would cut to another one's
	ApplyConfReply(st, rem, conf("abcdefghijklm", "yamn4@mixmin.net"), now.Add(-time.Hour), now, now, cfg)
	if _, err := Approve(st, rem.Address, "abcdefghijklm", now); err == nil || rem.Nick != "yamn4" {
		t.Errorf("13 characters: %v, nick %s", err, rem.Nick)
	}

	// approving a key without a pending change; errors
	k := st.Remailers["yamn@mixmin.net"].Keys["47c15db37d0d840b1f5ad4274384be22"]
	k.State = store.KeyStateRejected
	if _, err := Approve(st, "yamn@mixmin.net", k.KeyID, now); err != nil || k.State != store.KeyStateActive {
		t.Errorf("rejected key: %v %+v", err, k)
	}
	if _, err := Approve(st, "yamn@mixmin.net", k.KeyID, now); err == nil {
		t.Error("approved an active key")
	}
	if _, err := Approve(st, "nobody@example.org", "", now); err == nil {
		t.Error("unknown remailer")
	}
}

// TestApproveLeavesRejected: approving a key doesn't bring back a nick that
// the operator rejected, also one that reads as the keyid or as a kind.
func TestApproveLeavesRejected(t *testing.T) {
	const forged, next = "5f1e0d2c3b4a59687766554433221100", "ffff0d2c3b4a59687766554433221100"
	for _, tc := range []struct {
		nick     string // the rejected nick
		resolved bool   // the hourly job ran after the rejection
	}{
		{"mixmin", false},
		{"mixmin", true},
		{"key", false},
		{"nick", true},
		{next, true},
	} {
		st := pinned(now.Add(-3 * time.Hour))
		rem := st.Remailers["yamn4@mixmin.net"]
		applyAt(st, rem.Address, now.Add(-time.Hour), now, tc.nick+" yamn4@mixmin.net "+forged+" 4:0.2.7 M 2026-10-22 2026-11-05")
		if _, err := Reject(st, rem.Address, "nick", now); err != nil {
			t.Fatal(err)
		}
		if tc.resolved {
			ResolvePending(st, now, cfg)
		}
		for _, what := range []string{"", "nick", "key"} {
			if what == tc.nick {
				continue
			}
			if res, err := Approve(st, rem.Address, what, now); err == nil {
				t.Errorf("%+v: approve %q: %v", tc, what, res)
			}
		}
		applyAt(st, rem.Address, now.Add(time.Hour), now.Add(time.Hour), "yamn4 yamn4@mixmin.net "+next+" 4:0.2.7 M 2026-10-22 2026-11-05")
		res, err := Approve(st, rem.Address, next, now.Add(time.Hour))
		if err != nil || len(res) != 1 || res[0].KeyID != next || rem.Keys[next].State != store.KeyStateActive ||
			rem.Keys[forged] != nil || rem.Nick != "yamn4" {
			t.Errorf("%+v: %v %v, nick %s, forged key %+v", tc, res, err, rem.Nick, rem.Keys[forged])
		}
	}
}

func TestReject(t *testing.T) {
	st := pinned(now.Add(-3 * time.Hour))
	applyAt(st, "yamn@virebent.art", now.Add(-time.Hour), now, victorNext)
	rem := st.Remailers["yamn@virebent.art"]
	res, err := Reject(st, "yamn@virebent.art", "", now)
	if err != nil || !hasResult(res, victorNextID, Rejected, "by the operator") ||
		rem.Keys[victorNextID].State != store.KeyStateRejected || len(st.Pending) != 0 {
		t.Fatalf("%v %v", res, err)
	}
	if len(Pingable(rem, now, cfg.Retention)) != 1 {
		t.Error("rejected key pinged")
	}

	// a rejected nick is remembered, but not held against the key that came
	// with it: it may be the remailer's next one, listed by someone else
	const line = "mixmin yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05"
	st = pinned(now.Add(-3 * time.Hour))
	rem = st.Remailers["yamn@mixmin.net"]
	applyAt(st, rem.Address, now.Add(-time.Hour), now, line)
	if _, err := Reject(st, rem.Address, "mixmin", now); err != nil {
		t.Fatal(err)
	}
	pc := findPending(st, rem.Address, store.PendingNickChange, "mixmin")
	if pc == nil || !pc.Rejected {
		t.Fatalf("%+v", pc)
	}
	if applyAt(st, rem.Address, now, now, yamnNext); rem.Keys[pk(yamnNext).KeyID] == nil || rem.Keys[pk(yamnNext).KeyID].State != store.KeyStateActive {
		t.Errorf("the remailer's own line: %+v", rem.Keys[pk(yamnNext).KeyID])
	}
	res = applyAt(st, rem.Address, now.Add(time.Hour), now.Add(time.Hour),
		"mixmin yamn@mixmin.net ffff0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05")
	if !hasResult(res, "ffff0d2c3b4a59687766554433221100", Rejected, "rejected by the operator") ||
		rem.Keys["ffff0d2c3b4a59687766554433221100"] != nil || len(st.Pending) != 1 {
		t.Errorf("again: %v %v", res, st.Pending)
	}
	if res := ResolvePending(st, now.Add(48*time.Hour), cfg); len(res) != 0 || rem.Nick != "yamn" {
		t.Errorf("resolved a rejected change: %v", res)
	}
	if _, err := Reject(st, rem.Address, "mixmin", now); err == nil {
		t.Error("rejected twice")
	}
	// the operator changes his mind
	if _, err := Approve(st, rem.Address, "mixmin", now); err != nil || rem.Nick != "mixmin" || len(st.Pending) != 0 {
		t.Errorf("approve rejected: %v %s", err, rem.Nick)
	}

	// an active key without a pending change
	k := st.Remailers["yamn@mixmin.net"].Keys["47c15db37d0d840b1f5ad4274384be22"]
	if _, err := Reject(st, "yamn@mixmin.net", k.KeyID, now); err != nil || k.State != store.KeyStateRejected {
		t.Errorf("%v %+v", err, k)
	}
	if _, err := Reject(st, "yamn@mixmin.net", "nothing", now); err == nil {
		t.Error("rejected nothing")
	}
}

func TestExpire(t *testing.T) {
	st := pinned(now)
	rem := st.Remailers["yamn@mixmin.net"]
	day := 24 * time.Hour
	keys := []struct {
		id      string
		seen    time.Duration // before now
		expires string
		keep    bool
	}{
		{"a0000000000000000000000000000000", 6 * day, "2026-10-21", false}, // expired, past retention
		{"b0000000000000000000000000000000", 6 * day, "2026-11-05", true},  // valid, past retention
		{"c0000000000000000000000000000000", 4 * day, "2026-10-21", true},  // expired, within retention
		{"d0000000000000000000000000000000", 5 * day, "2026-10-21", true},  // exactly retention
		{"e0000000000000000000000000000000", 51 * day, "2027-01-05", false},
		{"f0000000000000000000000000000000", 50 * day, "2027-01-05", true},
		{"10000000000000000000000000000000", 49 * day, "2026-09-21", true}, // proven
		{"20000000000000000000000000000000", 51 * day, "2027-01-05", true}, // still answers
	}
	for _, k := range keys {
		rem.Keys[k.id] = key("yamn yamn@mixmin.net "+k.id+" 4:0.2.7 E 2026-09-20 "+k.expires, now.Add(-k.seen), store.KeyStateActive)
	}
	SetProven(rem.Keys["10000000000000000000000000000000"], now.Add(-6*day))
	SetProven(rem.Keys["20000000000000000000000000000000"], now.Add(-6*day))
	rem.Conf = &store.Conf{Nick: "yamn", LastUpdate: now.Add(-6 * day)}
	st.Remailers["yamn@virebent.art"].Conf = &store.Conf{Nick: "victor", LastUpdate: now.Add(-6 * day), DontExpire: true}
	st.Remailers["yamn4@mixmin.net"].Conf = &store.Conf{Nick: "yamn4", LastUpdate: now.Add(-4 * day)}
	st.Prospective = map[string][]store.Suggestion{
		"old@example.org":   {{Time: now.Add(-6 * day), Source: "victor"}},
		"mixed@example.org": {{Time: now.Add(-6 * day), Source: "victor"}, {Time: now.Add(-4 * day), Source: "yamn"}},
		"yamn@MIXMIN.net":   {{Time: now, Source: "victor"}}, // known meanwhile
	}
	st.Pending = []store.PendingChange{
		{Address: "yamn@mixmin.net", Kind: store.PendingKeyChange, New: "a0000000000000000000000000000000"}, // key goes
		{Address: "yamn@mixmin.net", Kind: store.PendingKeyChange, New: "b0000000000000000000000000000000"},
		{Address: "gone@example.org", Kind: store.PendingKeyChange, New: "b0000000000000000000000000000000"},
		{Address: "yamn@mixmin.net", Kind: store.PendingNickChange, New: "old", LastSeen: now.Add(-6 * day)},
		{Address: "yamn@mixmin.net", Kind: store.PendingNickChange, New: "recent", LastSeen: now.Add(-4 * day)},
		{Address: "yamn@mixmin.net", Kind: store.PendingNickChange, New: "nope", LastSeen: now.Add(-10 * day), Rejected: true},
		{Address: "yamn@mixmin.net", Kind: store.PendingNickChange, New: "longago", LastSeen: now.Add(-31 * day), Rejected: true},
	}
	victor := st.Remailers["yamn@virebent.art"]
	victor.TTL = 0
	yamn4 := st.Remailers["yamn4@mixmin.net"]
	yamn4.Status, yamn4.ResurrectionTTL = store.StatusTTLTimeout, 0

	res := Expire(st, now, cfg)

	for _, k := range keys {
		if _, ok := rem.Keys[k.id]; ok != k.keep {
			t.Errorf("key %s kept %v", k.id[:1], ok)
		}
	}
	if !hasResult(res, "e0000000000000000000000000000000", Expired, "50 days") {
		t.Errorf("%v", res)
	}
	if rem.Conf != nil || victor.Conf == nil || yamn4.Conf == nil {
		t.Error("confs")
	}
	if len(st.Prospective) != 1 || len(st.Prospective["mixed@example.org"]) != 1 || st.Prospective["mixed@example.org"][0].Source != "yamn" {
		t.Errorf("suggestions %v", st.Prospective)
	}
	var news []string
	for _, pc := range st.Pending {
		news = append(news, pc.New)
	}
	if strings.Join(news, " ") != "b0000000000000000000000000000000 recent nope" {
		t.Errorf("pending %v", news)
	}
	if victor.Status != store.StatusTTLTimeout || victor.ResurrectionTTL != store.DefaultResurrectionTTL || yamn4.Status != store.StatusDead {
		t.Errorf("states %s %s", victor.Status, yamn4.Status)
	}
	if !hasResult(res, "", State, "active -> ttl timeout") {
		t.Errorf("%v", res)
	}

	// a remailer without keys left; nothing to do the next day
	st.Pending, st.Prospective = nil, nil
	victor.Keys = map[string]*store.Key{"dd34d8b7f010229bb790a2402c9ffe65": key(victorLine, now.Add(-60*day), store.KeyStateActive)}
	Expire(st, now, cfg)
	if victor.Keys != nil || st.Pending != nil || st.Prospective != nil {
		t.Errorf("%v %v", victor.Keys, st.Pending)
	}
	// Of two long outages the first still counts.
	victor.Keys = map[string]*store.Key{"x": {LastSeen: now.Add(-107 * day), AnsweredAt: now.Add(-107 * day), ProvenAt: now.Add(-107 * day)}}
	victor.Pauses = store.Pauses{{From: now.Add(-107 * day), To: now.Add(-52 * day)}, {From: now.Add(-51 * day), To: now}}
	if Expire(st, now, cfg); len(victor.Keys) != 1 || len(victor.Pauses) != 2 {
		t.Errorf("%v %v", victor.Keys, victor.Pauses)
	}
}
