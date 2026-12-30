package keys

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-while/go-echolot/internal/replies"
	"github.com/go-while/go-echolot/internal/store"
)

const (
	// new keys, made up
	yamnNext   = "yamn yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05"
	victorNext = "victor yamn@virebent.art 0a1b2c3d4e5f60718293a4b5c6d7e8f9 4:0.2c M 2026-10-22 2026-11-05"
)

func apply(st *store.State, addr string, tok time.Time, lines ...string) []Result {
	var ks []replies.ParsedKey
	for _, l := range lines {
		ks = append(ks, pk(l))
	}
	return ApplyKeyReply(st, st.Remailers[addr], ks, tok, tok.Add(5*time.Minute), now, cfg)
}

func findPending(st *store.State, addr, kind, new string) *store.PendingChange {
	for i := range st.Pending {
		pc := &st.Pending[i]
		if pc.Address == addr && pc.Kind == kind && pc.New == new {
			return pc
		}
	}
	return nil
}

func TestFirstKeyTOFU(t *testing.T) {
	st := newState()
	rem := st.Remailers["yamn@mixmin.net"]
	rem.Status, rem.TTL, rem.ResurrectionTTL = store.StatusTTLTimeout, 0, 3
	tok := now.Add(-time.Hour)
	res := apply(st, "yamn@mixmin.net", tok, yamnLine)
	k := rem.Keys["47c15db37d0d840b1f5ad4274384be22"]
	if k == nil || k.State != store.KeyStateActive || rem.Nick != "yamn" {
		t.Fatalf("key %+v nick %q: %v", k, rem.Nick, res)
	}
	if !k.FirstSeen.Equal(tok) || !k.LastSeen.Equal(tok) || !k.LastReceived.Equal(tok.Add(5*time.Minute)) || k.Sightings != 1 {
		t.Errorf("times: %+v", k)
	}
	if !hasResult(res, k.KeyID, Accepted, "first key") || !hasResult(res, "", Accepted, "pinned") {
		t.Errorf("results: %v", res)
	}
	if rem.Status != store.StatusActive || rem.TTL != store.DefaultTTL || rem.ResurrectionTTL != store.DefaultResurrectionTTL {
		t.Errorf("not restored: %+v", rem)
	}
	if len(st.Pending) != 0 {
		t.Errorf("pending: %v", st.Pending)
	}
}

func TestNewKey(t *testing.T) {
	seen := now.Add(-3 * time.Hour)
	tok := now.Add(-time.Hour)
	for _, tc := range []struct {
		name    string
		setup   func(st *store.State)
		addr    string
		line    string
		want    Decision
		reason  string
		pending []string // kind:old:new
	}{
		{name: "rotation inside the window", addr: "yamn@mixmin.net", line: yamnNext,
			want: Rotation, reason: "current key 47c15db37d0d840b1f5ad4274384be22 expires 2026-10-23"},
		{name: "outside the window (self-check: key not in secring)", addr: "yamn@virebent.art", line: victorNext,
			want: Quarantined, reason: "is valid for another",
			pending: []string{"key:dd34d8b7f010229bb790a2402c9ffe65:0a1b2c3d4e5f60718293a4b5c6d7e8f9"}},
		{name: "current key already expired", addr: "yamn@virebent.art", line: victorNext,
			setup: func(st *store.State) {
				k := st.Remailers["yamn@virebent.art"].Keys["dd34d8b7f010229bb790a2402c9ffe65"]
				k.Created, k.Expires = date("2026-10-07"), date("2026-10-21")
			},
			want: Accepted, reason: "no valid key"},
		{name: "current key quarantined only", addr: "yamn@virebent.art", line: victorNext,
			setup: func(st *store.State) {
				st.Remailers["yamn@virebent.art"].Keys["dd34d8b7f010229bb790a2402c9ffe65"].State = store.KeyStateQuarantined
			},
			want: Accepted, reason: "no valid key"},
		{name: "created before the current key", addr: "yamn@mixmin.net",
			line: "yamn yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-17 2026-10-31",
			want: Quarantined, reason: "created 2026-10-17 before the current key",
			pending: []string{"key:47c15db37d0d840b1f5ad4274384be22:5f1e0d2c3b4a59687766554433221100"}},
		{name: "self-check: name with another address", addr: "yamn4@mixmin.net",
			line: "yamn yamn4@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 M 2026-10-22 2026-11-05",
			want: Quarantined, reason: "nick yamn is pinned to yamn@mixmin.net",
			pending: []string{
				"nick:yamn4:yamn",
				"key:97e043d6925403e32ed7bfe9a23e270e:5f1e0d2c3b4a59687766554433221100"}},
		{name: "self-check: address under another name", addr: "yamn@mixmin.net",
			line: "mixmin yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05",
			want: Quarantined, reason: "nick mixmin is not the pinned nick yamn",
			pending: []string{"nick:yamn:mixmin"}},
		{name: "13-character nick on an unpinned remailer", addr: "yamn@mixmin.net",
			setup: func(st *store.State) {
				rem := st.Remailers["yamn@mixmin.net"]
				rem.Nick, rem.Keys = "", nil
			},
			line: "abcdefghijklm yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05",
			want: Quarantined, reason: "longer than 12 characters",
			pending: []string{"nick::abcdefghijklm"}},
		{name: "12-character nick on an unpinned remailer", addr: "yamn@mixmin.net",
			setup: func(st *store.State) {
				rem := st.Remailers["yamn@mixmin.net"]
				rem.Nick, rem.Keys = "", nil
			},
			line: "abcdefghijkl yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05",
			want: Accepted, reason: "first key"},
		{name: "nick taken, unpinned remailer", addr: "yamn4@mixmin.net",
			setup: func(st *store.State) {
				rem := st.Remailers["yamn4@mixmin.net"]
				rem.Nick, rem.Keys = "", nil
			},
			line: "victor yamn4@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 M 2026-10-22 2026-11-05",
			want: Quarantined, reason: "nick victor is pinned to yamn@virebent.art",
			pending: []string{"nick::victor"}},
		{name: "fails CheckKey", addr: "yamn@mixmin.net",
			line: "yamn yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-07 2026-10-21",
			want: Rejected, reason: "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := pinned(seen)
			if tc.setup != nil {
				tc.setup(st)
			}
			rem := st.Remailers[tc.addr]
			oldNick := rem.Nick
			res := apply(st, tc.addr, tok, tc.line)
			p := pk(tc.line)
			if !hasResult(res, p.KeyID, tc.want, tc.reason) {
				t.Fatalf("want %s %q, got %v", tc.want, tc.reason, res)
			}
			k := rem.Keys[p.KeyID]
			switch tc.want {
			case Rejected:
				if k != nil {
					t.Errorf("stored a rejected key")
				}
			case Quarantined:
				if k == nil || k.State != store.KeyStateQuarantined {
					t.Errorf("key %+v", k)
				}
				if rem.Nick != oldNick {
					t.Errorf("nick changed to %q", rem.Nick)
				}
			default:
				if k == nil || k.State != store.KeyStateActive || rem.Nick != p.Nick {
					t.Errorf("key %+v nick %q", k, rem.Nick)
				}
			}
			var got []string
			for _, pc := range st.Pending {
				got = append(got, pc.Kind+":"+pc.Old+":"+pc.New)
				if !pc.Since.Equal(now) {
					t.Errorf("Since %s", pc.Since)
				}
			}
			if len(got) != len(tc.pending) {
				t.Fatalf("pending %v, want %v", got, tc.pending)
			}
			for i := range got {
				if got[i] != tc.pending[i] {
					t.Errorf("pending %v, want %v", got, tc.pending)
				}
			}
		})
	}
}

func TestKnownKey(t *testing.T) {
	seen := now.Add(-3 * time.Hour)
	const id = "47c15db37d0d840b1f5ad4274384be22"
	st := pinned(seen)
	rem := st.Remailers["yamn@mixmin.net"]
	k := rem.Keys[id]

	// replays: same and older token time
	for _, tok := range []time.Time{seen, seen.Add(-time.Hour)} {
		res := apply(st, rem.Address, tok, yamnLine)
		if !hasResult(res, id, Ignored, "replay") || k.Sightings != 1 || !k.LastSeen.Equal(seen) {
			t.Errorf("replay at %s: %v %+v", tok, res, k)
		}
	}
	// 20 min later: seen, not a new sighting
	res := apply(st, rem.Address, seen.Add(20*time.Minute), yamnLine)
	if !hasResult(res, id, Seen, "") || k.Sightings != 1 || !k.LastSeen.Equal(seen.Add(20*time.Minute)) {
		t.Errorf("20 min: %v %+v", res, k)
	}
	// 29 min after the first: still one
	apply(st, rem.Address, seen.Add(29*time.Minute), yamnLine)
	if k.Sightings != 1 {
		t.Errorf("29 min: %d sightings", k.Sightings)
	}
	// 30 min after the first counted one, though only 1 min after the last
	// reply: two
	apply(st, rem.Address, seen.Add(30*time.Minute), yamnLine)
	if k.Sightings != 2 || !k.SightedAt.Equal(seen.Add(30*time.Minute)) {
		t.Errorf("30 min: %+v", k)
	}
	// replies every 10 min: one sighting per 30 min
	for m := 40; m <= 90; m += 10 {
		apply(st, rem.Address, seen.Add(time.Duration(m)*time.Minute), yamnLine)
	}
	if k.Sightings != 4 || !k.LastReceived.Equal(seen.Add(95*time.Minute)) {
		t.Errorf("90 min: %+v", k)
	}

	// another version, caps or dates: stored once a second reply says so
	next := "yamn yamn@mixmin.net " + id + " 4:0.2.8 M 2026-10-18 2026-10-24"
	for _, m := range []int{100, 129} { // not 30 min apart
		res = apply(st, rem.Address, seen.Add(time.Duration(m)*time.Minute), next)
		if !hasResult(res, id, Quarantined, "waiting for a second reply") || k.Version != "4:0.2.7" || k.Caps != "E" ||
			k.Expires != date("2026-10-23") || !k.LastSeen.Equal(seen.Add(90*time.Minute)) {
			t.Errorf("%d min: %v %+v", m, res, k)
		}
	}
	res = apply(st, rem.Address, seen.Add(130*time.Minute), next)
	if !hasResult(res, id, Seen, "") || k.Version != "4:0.2.8" || k.Caps != "M" || k.Expires != date("2026-10-24") ||
		k.State != store.KeyStateActive {
		t.Errorf("update: %v %+v", res, k)
	}
	// the same key under another nick: a nick change; the key isn't touched
	last := k.LastSeen
	res = apply(st, rem.Address, seen.Add(5*time.Hour), "mixmin yamn@mixmin.net "+id+" 4:0.2.8 M 2026-10-18 2026-10-24")
	if !hasResult(res, id, Quarantined, "not the pinned nick") || k.Nick != "yamn" || !k.LastSeen.Equal(last) ||
		findPending(st, rem.Address, store.PendingNickChange, "mixmin") == nil {
		t.Errorf("nick: %v %+v %v", res, k, st.Pending)
	}
	// a rejected key stays rejected
	k.State = store.KeyStateRejected
	res = apply(st, rem.Address, seen.Add(6*time.Hour), yamnLine)
	if !hasResult(res, id, Rejected, "by the operator") || k.State != store.KeyStateRejected || !k.LastSeen.Equal(seen.Add(6*time.Hour)) {
		t.Errorf("rejected: %v %+v", res, k)
	}
}

// TestForgedLine: the keyid covers only the public key, so whoever saw a
// request can list a key with other dates and caps.  One such reply doesn't
// last, also when it is the first to list the remailer's next key.
func TestForgedLine(t *testing.T) {
	const forged = "yamn yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 M 2026-10-22 2026-10-23"
	st := pinned(now.Add(-6 * time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	first := now.Add(-5 * time.Hour)
	apply(st, rem.Address, first, forged)
	k := rem.Keys[pk(yamnNext).KeyID]
	for i, want := range []string{"2026-10-23", "2026-10-23", "2026-11-05"} { // the second is a replay
		apply(st, rem.Address, first.Add(time.Duration(i)*30*time.Minute), yamnNext)
		if i == 1 {
			apply(st, rem.Address, first, forged) // sent again
		}
		if k.Expires != date(want) {
			t.Errorf("reply %d: expires %s, want %s", i, k.Expires, want)
		}
	}
	if k.Caps != "E" || k.State != store.KeyStateActive || len(st.Pending) != 0 {
		t.Errorf("%+v, pending %v", k, st.Pending)
	}

	// later: the remailer's own reply to the same request takes it back
	for i := range 4 {
		tok := now.Add(time.Duration(i-4) * 30 * time.Minute)
		apply(st, rem.Address, tok, forged)
		if apply(st, rem.Address, tok, yamnNext); k.Expires != date("2026-11-05") || k.Caps != "E" || !k.LastSeen.Equal(tok) {
			t.Errorf("request %d: %+v", i, k)
		}
	}
}

// A new key is judged against the proven key, not against a later
// unproven one: a forged key that got in as a rotation while the proven
// key had < 72 h left must not quarantine the real next key (§9.2).
func TestRotationAfterUnprovenKey(t *testing.T) {
	const fake = "yamn yamn@mixmin.net fa4efa4efa4efa4efa4efa4efa4efa4e 4:0.2.7 E 2026-10-22 2027-10-22"
	for _, tc := range []struct {
		name   string
		now    time.Time
		want   Decision
		reason string
	}{
		{"proven key still valid", now, Rotation, "current key 47c15db37d0d840b1f5ad4274384be22"},
		{"proven key expired", now.Add(48 * time.Hour), Accepted, "no valid key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := pinned(now.Add(-3 * time.Hour))
			rem := st.Remailers["yamn@mixmin.net"]
			SetProven(rem.Keys["47c15db37d0d840b1f5ad4274384be22"], now.Add(-3*time.Hour))
			if res := apply(st, "yamn@mixmin.net", now.Add(-2*time.Hour), fake); !hasResult(res, pk(fake).KeyID, Rotation, "") {
				t.Fatalf("fake key: %v", res)
			}
			tok := tc.now.Add(-time.Hour)
			res := ApplyKeyReply(st, rem, []replies.ParsedKey{pk(yamnNext)}, tok, tok.Add(5*time.Minute), tc.now, cfg)
			k := rem.Keys[pk(yamnNext).KeyID]
			if !hasResult(res, pk(yamnNext).KeyID, tc.want, tc.reason) || k == nil || k.State != store.KeyStateActive || len(st.Pending) != 0 {
				t.Errorf("%v, key %+v, pending %v", res, k, st.Pending)
			}
		})
	}
}

func TestTwoKeysInOneReply(t *testing.T) {
	// the older is applied first, whatever the order in the reply
	st := newState()
	res := apply(st, "yamn@mixmin.net", now.Add(-time.Hour), yamnNext, yamnLine)
	if !hasResult(res, "47c15db37d0d840b1f5ad4274384be22", Accepted, "first key") ||
		!hasResult(res, "5f1e0d2c3b4a59687766554433221100", Rotation, "") || len(st.Pending) != 0 {
		t.Errorf("%v", res)
	}
}

func TestQuarantinedKeySightings(t *testing.T) {
	st := pinned(now.Add(-3 * time.Hour))
	tok := now.Add(-2 * time.Hour)
	apply(st, "yamn@virebent.art", tok, victorNext)
	res := apply(st, "yamn@virebent.art", tok.Add(time.Hour), victorNext)
	k := st.Remailers["yamn@virebent.art"].Keys[pk(victorNext).KeyID]
	if k.Sightings != 2 || k.State != store.KeyStateQuarantined || !hasResult(res, k.KeyID, Quarantined, "2 sightings") {
		t.Errorf("%v %+v", res, k)
	}
	if len(st.Pending) != 1 {
		t.Errorf("duplicate pending: %v", st.Pending)
	}
}

// TestNickChangeOver: a nick change is open only until a reply to the same
// or a later request has the pinned nick again.
func TestNickChangeOver(t *testing.T) {
	st := pinned(now.Add(-3 * time.Hour))
	const line = "mixmin yamn@mixmin.net 5f1e0d2c3b4a59687766554433221100 4:0.2.7 E 2026-10-22 2026-11-05"
	tok := now.Add(-2 * time.Hour)
	apply(st, "yamn@mixmin.net", tok, line)
	apply(st, "yamn@mixmin.net", tok.Add(time.Hour), line)
	pc := findPending(st, "yamn@mixmin.net", store.PendingNickChange, "mixmin")
	if pc == nil || !pc.LastSeen.Equal(tok.Add(time.Hour)) || len(st.Pending) != 1 { // the key itself is a normal rotation
		t.Fatalf("%v", st.Pending)
	}
	apply(st, "yamn@mixmin.net", tok.Add(30*time.Minute), yamnLine) // a late reply
	if len(st.Pending) != 1 {
		t.Error("a reply to an older request ended the change")
	}
	// Whatever else is new: the version, or the key, which goes into quarantine.
	for i, with := range []string{strings.Replace(yamnLine, "4:0.2.7", "4:0.2.9", 1),
		"yamn yamn@mixmin.net 00112233445566778899aabbccddeeff 4:0.2.7 E 2026-10-01 2026-11-05"} {
		at := tok.Add(time.Duration(i+1) * time.Hour)
		apply(st, "yamn@mixmin.net", at, line)
		res := apply(st, "yamn@mixmin.net", at, with)
		if !hasResult(res, "", Dropped, "still calls itself yamn") || findPending(st, "yamn@mixmin.net", store.PendingNickChange, "mixmin") != nil {
			t.Errorf("%s: %v %v", with, res, st.Pending)
		}
	}
}

// A new key that comes with a nick the operator has to approve: its next
// replies count as sightings and keep it seen, or it would stop being
// pinged and could expire before the operator answers.
func TestQuarantinedKeyWithNickChangeStaysSeen(t *testing.T) {
	st := newState()
	rem := st.Remailers["yamn@mixmin.net"]
	const id = "5f1e0d2c3b4a59687766554433221100"
	line := "abcdefghijklm yamn@mixmin.net " + id + " 4:0.2.7 E 2026-10-22 2026-11-05"
	tok := now.Add(-3 * time.Hour)
	apply(st, rem.Address, tok, line)
	k := rem.Keys[id]
	if k == nil || k.State != store.KeyStateQuarantined || k.Sightings != 1 {
		t.Fatalf("first reply: %+v", k)
	}
	pinned := rem.Nick
	apply(st, rem.Address, tok.Add(time.Hour), line)
	if k.Sightings != 2 || !k.LastSeen.Equal(tok.Add(time.Hour)) || k.State != store.KeyStateQuarantined || rem.Nick != pinned {
		t.Errorf("second reply: sightings %d, last seen %s, state %s, nick %q", k.Sightings, k.LastSeen, k.State, rem.Nick)
	}
	if findPending(st, rem.Address, store.PendingNickChange, "abcdefghijklm") == nil {
		t.Errorf("pending: %v", st.Pending)
	}
}

func TestOtherAddresses(t *testing.T) {
	st := pinned(now.Add(-3 * time.Hour))
	res := apply(st, "yamn@virebent.art", now.Add(-time.Hour),
		"frell frell@frell.eu.org 1234567890abcdef1234567890abcdef 4:0.2.7 M 2026-10-20 2026-11-03",
		yamn4Line)
	if !hasResult(res, "", Suggested, "key reply of victor") ||
		!hasResult(res, "97e043d6925403e32ed7bfe9a23e270e", Ignored, "key reply of victor") {
		t.Errorf("%v", res)
	}
	s := st.Prospective["frell@frell.eu.org"]
	if len(s) != 1 || s[0].Source != "victor" || !s[0].Time.Equal(now) {
		t.Errorf("suggestions %v", st.Prospective)
	}
	if len(st.Remailers) != 3 || len(st.Remailers["yamn@virebent.art"].Keys) != 1 || len(st.Remailers["yamn4@mixmin.net"].Keys) != 1 {
		t.Error("stored a key for another address")
	}
	// the same suggestion again only updates its time
	ApplyKeyReply(st, st.Remailers["yamn@virebent.art"],
		[]replies.ParsedKey{pk("frell frell@FRELL.eu.org 1234567890abcdef1234567890abcdef 4:0.2.7 M 2026-10-20 2026-11-03")},
		now, now, now.Add(time.Hour), cfg)
	s = st.Prospective["frell@frell.eu.org"]
	if len(s) != 1 || !s[0].Time.Equal(now.Add(time.Hour)) || len(st.Prospective) != 1 {
		t.Errorf("suggestions %v", st.Prospective)
	}
}

func TestStatusRestore(t *testing.T) {
	for _, tc := range []struct{ from, want string }{
		{store.StatusTTLTimeout, store.StatusActive},
		{store.StatusDead, store.StatusActive},
		{store.StatusDisabled, store.StatusDisabled},
		{store.StatusNotARemailer, store.StatusNotARemailer},
	} {
		st := pinned(now.Add(-3 * time.Hour))
		rem := st.Remailers["yamn@mixmin.net"]
		rem.Status, rem.TTL = tc.from, -1
		apply(st, rem.Address, now.Add(-time.Hour), yamnLine)
		if rem.Status != tc.want || rem.TTL != store.DefaultTTL {
			t.Errorf("%s: %s ttl %d", tc.from, rem.Status, rem.TTL)
		}
	}
	// a known key with another version is one, but its replay isn't
	st := pinned(now.Add(-3 * time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	rem.Status, rem.TTL = store.StatusTTLTimeout, 0
	const upgraded = "yamn yamn@mixmin.net 47c15db37d0d840b1f5ad4274384be22 4:0.2.8 E 2026-10-18 2026-10-23"
	if apply(st, rem.Address, now.Add(-time.Hour), upgraded); rem.Status != store.StatusActive || rem.TTL != store.DefaultTTL {
		t.Errorf("another version: %+v", rem)
	}
	// nor is any other replay, or a known key with another nick: that
	// doesn't move LastSeen, so a replay looks the same
	rem.Status, rem.TTL = store.StatusTTLTimeout, 0
	for name, r := range map[string]struct {
		tok  time.Time
		line string
	}{
		"replay":          {now.Add(-3 * time.Hour), yamnLine},
		"version, replay": {now.Add(-time.Hour), upgraded},
		"version, soon":   {now.Add(-time.Hour + time.Minute), upgraded},
		"nick":            {now, "mixmin yamn@mixmin.net 47c15db37d0d840b1f5ad4274384be22 4:0.2.7 E 2026-10-18 2026-10-23"},
	} {
		apply(st, rem.Address, r.tok, r.line)
		if rem.Status != store.StatusTTLTimeout || rem.TTL != 0 {
			t.Errorf("%s restored: %+v", name, rem)
		}
	}
}

func conf(nick, addr string, supported ...string) *replies.ConfReply {
	c := &replies.ConfReply{
		Type: "Mixmaster 4:0.2.7", Nick: nick, Address: addr, Options: "middle v2",
		Caps: `$remailer{"` + nick + `"} = "<` + addr + `> middle v2";`,
	}
	for _, l := range supported {
		c.Supported = append(c.Supported, pk(l).SummaryLine)
	}
	return c
}

// keyLines makes n lines with new keyids from seed on, valid now.
func keyLines(addr, created string, seed, n int) (ls []string) {
	for i := range n {
		ls = append(ls, fmt.Sprintf("yamn %s %032x 4:0.2.7 E %s 2026-11-05", addr, seed+i, created))
	}
	return ls
}

// TestKeysBounded: a reply with thousands of keys, sent again and again on
// one token, neither fills the state nor keeps out the remailer's next key.
func TestKeysBounded(t *testing.T) {
	for _, created := range []string{
		"2026-10-22", // later than the current key's: normal rotations
		"2026-10-17", // before it: quarantined
	} {
		st := pinned(now.Add(-6 * time.Hour))
		rem := st.Remailers["yamn@mixmin.net"]
		cur := rem.Keys[pk(yamnLine).KeyID]
		SetProven(cur, now)
		stolen := now.Add(-5 * time.Hour)
		res := apply(st, rem.Address, stolen, keyLines(rem.Address, created, 1, 2000)...)
		if len(rem.Keys) != MaxKeys || len(st.Pending) > MaxKeys || len(res) > MaxKeys+1 ||
			!hasResult(res, "", Ignored, fmt.Sprintf("%d new keys not stored", 2000-MaxKeys+1)) {
			t.Fatalf("%s: %d keys, %d pending, %d results", created, len(rem.Keys), len(st.Pending), len(res))
		}
		next := pk(yamnNext).KeyID
		res = apply(st, rem.Address, now.Add(-3*time.Hour), yamnLine, yamnNext)
		if !hasResult(res, next, Rotation, "") || len(rem.Keys) != MaxKeys || len(st.Pending) > MaxKeys {
			t.Errorf("%s: next key: %v", created, res)
		}
		apply(st, rem.Address, stolen, keyLines(rem.Address, created, 5000, 2000)...)
		if rem.Keys[next] == nil || rem.Keys[cur.KeyID] != cur || len(rem.Keys) != MaxKeys {
			t.Errorf("%s: the replay pushed out a key: %v", created, rem.Keys)
		}
		// nor does it show that the remailer is alive
		rem.TTL = 1
		if apply(st, rem.Address, stolen, keyLines(rem.Address, created, 9000, 1)...); rem.TTL != 1 {
			t.Errorf("%s: a replay restored the TTL", created)
		}
		// every pending key change has its key
		for _, pc := range st.Pending {
			if rem.Keys[pc.New] == nil {
				t.Errorf("%s: pending change without key: %+v", created, pc)
			}
		}
	}
}

// TestKeysBoundedKeeps: a flood on a newer token pushes out unproven keys,
// but not the current key, proven or not, nor keys the operator rejected or
// that have expired, which take up no place.
func TestKeysBoundedKeeps(t *testing.T) {
	for _, proven := range []bool{true, false} {
		st := pinned(now.Add(-6 * time.Hour))
		rem := st.Remailers["yamn@mixmin.net"]
		cur := rem.Keys[pk(yamnLine).KeyID]
		if proven {
			SetProven(cur, now)
		}
		rej := key(yamnNext, now.Add(-6*time.Hour), store.KeyStateRejected)
		rem.Keys[rej.KeyID] = rej
		old := key("yamn yamn@mixmin.net 00000000000000000000000000abcdef 4:0.2.7 E 2026-10-01 2026-10-20", now.Add(-2*24*time.Hour), store.KeyStateActive)
		if proven {
			SetProven(old, now)
		}
		rem.Keys[old.KeyID] = old
		for i := range 4 {
			apply(st, rem.Address, now.Add(time.Duration(i-5)*time.Hour), keyLines(rem.Address, "2026-10-17", 1+100*i, 50)...)
		}
		if rem.Keys[cur.KeyID] != cur || rem.Keys[rej.KeyID] != rej || rem.Keys[old.KeyID] != old || len(rem.Keys) != MaxKeys+2 {
			t.Errorf("proven %v: %v", proven, rem.Keys)
		}
	}
}

// TestKeysBoundedListed: a new key takes the place of one that isn't listed
// any more, not of the remailer's next key, which came first but still is.
func TestKeysBoundedListed(t *testing.T) {
	st := pinned(now.Add(-6 * time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	apply(st, rem.Address, now.Add(-5*time.Hour), yamnNext)
	apply(st, rem.Address, now.Add(-4*time.Hour), keyLines(rem.Address, "2026-10-22", 1, MaxKeys-2)...)
	apply(st, rem.Address, now.Add(-3*time.Hour), yamnNext)
	apply(st, rem.Address, now.Add(-2*time.Hour), keyLines(rem.Address, "2026-10-22", 100, 1)...)
	if rem.Keys[pk(yamnNext).KeyID] == nil || len(rem.Keys) != MaxKeys {
		t.Errorf("%v", rem.Keys)
	}
}

// TestNextKeyAfterForgedDates: two replies raise the dates of the current key.
// The remailer's next key is a normal rotation all the same.
func TestNextKeyAfterForgedDates(t *testing.T) {
	st := pinned(now.Add(-time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	cur := rem.Keys[pk(yamnLine).KeyID]
	SetProven(cur, now)
	cur.Sightings = 2
	forged := yamnLine[:len(yamnLine)-len("2026-10-23")] + "2027-10-01"
	apply(st, rem.Address, now.Add(-50*time.Minute), forged)
	apply(st, rem.Address, now.Add(-10*time.Minute), forged)
	if cur.Expires.String() != "2027-10-01" {
		t.Fatalf("%+v", cur)
	}
	res := apply(st, rem.Address, now, yamnNext)
	if k := rem.Keys[pk(yamnNext).KeyID]; k == nil || k.State != store.KeyStateActive {
		t.Errorf("the next key: %+v, %v", k, res)
	}
}

// TestForgedFirstDates: somebody lists the current key first, with an early
// expiry, and later again.  Once two replies corrected it, a new key is no normal
// rotation.
func TestForgedFirstDates(t *testing.T) {
	addr, id := "yamn@virebent.art", pk(victorLine).KeyID
	forged := victorLine[:len(victorLine)-len("2026-10-31")] + now.Add(24*time.Hour).Format("2006-01-02")
	for _, lines := range [][]string{
		{forged, victorLine, victorLine, forged, forged, victorLine, victorLine},
		{victorLine, forged, forged, victorLine, victorLine, victorLine, victorLine},
	} {
		st := newState()
		for i, l := range lines {
			apply(st, addr, now.Add(time.Duration(i-7)*time.Hour), l)
		}
		SetProven(st.Remailers[addr].Keys[id], now)
		if res := apply(st, addr, now, victorNext); !hasResult(res, victorNextID, Quarantined, "is valid for another") {
			t.Errorf("%v, another key: %v", lines, res)
		}
	}
}

// TestNewKeyOnOldToken: the next key, listed by somebody else on a token from
// before the current key was last seen, isn't stored: it would count as older.
func TestNewKeyOnOldToken(t *testing.T) {
	st := pinned(now.Add(-time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	SetProven(rem.Keys[pk(yamnLine).KeyID], now)
	next := pk(yamnNext).KeyID
	if res := apply(st, rem.Address, now.Add(-2*time.Hour), yamnNext); rem.Keys[next] != nil {
		t.Errorf("stored: %v", res)
	}
	if res := apply(st, rem.Address, now, yamnNext); rem.Keys[next] == nil {
		t.Errorf("not stored: %v", res)
	}
}

// TestOldKeysKept: yamn makes a key every 3 to 4 days with a key_life of 5, and
// answers pings to each for 28 more days: none of these can come back as new.
func TestOldKeysKept(t *testing.T) {
	st := pinned(now.Add(-time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	SetProven(rem.Keys[pk(yamnLine).KeyID], now)
	lines := keyLines(rem.Address, "2026-10-22", 1, 11)
	for i, l := range lines[:10] {
		k := key(l, now.Add(-time.Hour), store.KeyStateActive)
		k.FirstSeen = now.Add(-time.Duration(4*(i+1)) * 24 * time.Hour)
		SetProven(k, k.FirstSeen)
		rem.Keys[k.KeyID] = k
	}
	apply(st, rem.Address, now, lines[10], lines[9])
	if k := rem.Keys[pk(lines[9]).KeyID]; k == nil || !k.FirstSeen.Equal(now.Add(-40*24*time.Hour)) {
		t.Errorf("the oldest key: %+v", k)
	}
}

// TestKeysBoundedOld: old keys that somebody lists with new dates don't keep
// out the next one, nor add to the pings, and the oldest one goes.
func TestKeysBoundedOld(t *testing.T) {
	const old = 50 // MaxOldKeys
	st := pinned(now.Add(-time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	SetProven(rem.Keys[pk(yamnLine).KeyID], now)
	for i, l := range keyLines(rem.Address, "2026-10-20", 1, old) {
		k := key(l, now.Add(-time.Hour), store.KeyStateActive)
		k.FirstSeen = now.Add(-time.Duration(i+1) * 24 * time.Hour)
		SetProven(k, k.FirstSeen)
		rem.Keys[k.KeyID] = k
	}
	oldest := pk(keyLines(rem.Address, "2026-10-20", old, 1)[0]).KeyID
	if apply(st, rem.Address, now, yamnNext); rem.Keys[oldest] != nil || len(rem.Keys) != old+1 {
		t.Errorf("%d keys, the oldest one: %v", len(rem.Keys), rem.Keys[oldest])
	}
	if k := rem.Keys[pk(yamnNext).KeyID]; k == nil || k.State != store.KeyStateActive {
		t.Errorf("the next key: %+v", k)
	}
	if ks := Pingable(rem, now, cfg.Retention); len(ks) != 2*MaxKeys || ks[0].KeyID != pk(yamnNext).KeyID || ks[1].KeyID != pk(yamnLine).KeyID {
		t.Errorf("%d pinged: %v", len(ks), ks)
	}
}

// TestOldKeyListedAgain: whoever lists a remailer's old key again, weeks later
// and with new dates, doesn't get it published instead of the current one, nor
// does it stand against the next one.
func TestOldKeyListedAgain(t *testing.T) {
	day := 24 * time.Hour
	st := pinned(now.Add(-time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	old := rem.Keys[pk(yamnLine).KeyID]
	apply(st, rem.Address, now, yamnNext)
	cur := rem.Keys[pk(yamnNext).KeyID]
	old.Sightings = 2
	SetProven(old, now)
	SetProven(cur, now)
	later := now.Add(12 * day)
	Expire(st, later, cfg)
	for h := range 2 { // two replies say the same
		at := later.Add(time.Duration(h) * time.Hour)
		applyAt(st, rem.Address, at, at, strings.Replace(yamnLine, "2026-10-18 2026-10-23", "2026-11-02 2027-11-02", 1))
	}
	old.AnsweredAt, cur.AnsweredAt = later, later // yamn still answers pings to it
	if k := Publishable(rem, later, true); k != cur || !Valid(old, later) {
		t.Errorf("published %+v, the old one is %+v", k, old)
	}
	expired := now.Add(15 * day) // the current key; the old one still answers
	old.AnsweredAt = expired
	if k := Publishable(rem, expired, true); k != nil {
		t.Errorf("published after the current one ended: %+v", k)
	}
	const next = "yamn yamn@mixmin.net ffff0d2c3b4a59687766554433221100 4:0.2.7 E 2026-11-06 2026-11-20"
	if res := applyAt(st, rem.Address, expired, expired, next); !hasResult(res, pk(next).KeyID, Accepted, "no valid key") {
		t.Errorf("the next key: %v", res)
	}
}

func TestRotationBase(t *testing.T) {
	old := key(strings.Replace(yamnLine, "2026-10-23", "2027-10-23", 1), now.Add(-20*24*time.Hour), store.KeyStateActive)
	expired := key(victorLine, now.Add(-10*24*time.Hour), store.KeyStateActive)
	expired.Expires = date("2026-10-21")
	cur := key(yamnNext, now, store.KeyStateActive)
	for _, k := range []*store.Key{old, expired, cur} {
		k.Address = "yamn@mixmin.net"
		k.Nick = "yamn"
	}
	SetProven(old, now)
	SetProven(expired, now)
	for _, tc := range []struct {
		name         string
		keys         []*store.Key
		requireProof bool
		want         *store.Key
	}{
		{"an older one still valid", []*store.Key{old, expired}, true, nil},
		{"a newer one, not proven", []*store.Key{old, expired, cur}, true, nil},
		{"proof not required", []*store.Key{old, expired, cur}, false, cur},
		{"none expired", []*store.Key{old}, true, old},
	} {
		rem := &store.Remailer{Address: "yamn@mixmin.net", Nick: "yamn", Keys: map[string]*store.Key{}}
		for _, k := range tc.keys {
			rem.Keys[k.KeyID] = k
		}
		if k := rotationBase(rem, now, tc.requireProof); k != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, k, tc.want)
		}
	}
}

// TestExpiredKeyListedAgain: an expired key that no ping has proven counts as
// a new one, so a too early expiry date from somebody else doesn't stick.
func TestExpiredKeyListedAgain(t *testing.T) {
	st := pinned(now.Add(-time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	apply(st, rem.Address, now, strings.Replace(yamnNext, "2026-11-05", "2026-10-23", 1))
	at := now.Add(36 * time.Hour)
	if applyAt(st, rem.Address, now, at, yamnNext); rem.Keys[pk(yamnNext).KeyID].Expires != date("2026-10-23") {
		t.Errorf("on the same token: %+v", rem.Keys[pk(yamnNext).KeyID])
	}
	if applyAt(st, rem.Address, at, at, yamnNext); rem.Keys[pk(yamnNext).KeyID].Expires != date("2026-11-05") {
		t.Errorf("%+v", rem.Keys[pk(yamnNext).KeyID])
	}
}

// TestKeysBoundedNoProof: without keys.require_proof, the keys of a flood
// become current, but don't push out the one that was.
func TestKeysBoundedNoProof(t *testing.T) {
	c := cfg
	c.RequireProof = false
	st := pinned(now.Add(-6 * time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	var ks []replies.ParsedKey
	for _, l := range keyLines(rem.Address, "2026-10-22", 1, 50) {
		ks = append(ks, pk(l))
	}
	ApplyKeyReply(st, rem, ks, now.Add(-time.Hour), now, now, c)
	if rem.Keys[pk(yamnLine).KeyID] == nil || len(rem.Keys) != MaxKeys {
		t.Errorf("%v", rem.Keys)
	}
}

// TestKeysBoundedReplacing: the old key of a pending key change isn't pushed
// out, or the change would no longer see that it is still listed.
func TestKeysBoundedReplacing(t *testing.T) {
	st := pinned(now.Add(-6 * time.Hour))
	rem := st.Remailers["yamn@mixmin.net"]
	SetProven(rem.Keys[pk(yamnLine).KeyID], now)
	old := key("yamn yamn@mixmin.net 00000000000000000000000000abcdef 4:0.2.7 E 2026-10-01 2026-11-01", now.Add(-6*time.Hour), store.KeyStateActive)
	rem.Keys[old.KeyID] = old
	st.Pending = []store.PendingChange{{Address: rem.Address, Kind: store.PendingKeyChange, Old: old.KeyID, New: pk(yamnLine).KeyID, Since: now}}
	apply(st, rem.Address, now.Add(-time.Hour), keyLines(rem.Address, "2026-10-17", 1, 50)...)
	if rem.Keys[old.KeyID] != old || len(rem.Keys) != MaxKeys {
		t.Errorf("%v", rem.Keys)
	}
}

// TestKeysBoundedSilent: keys that somebody got proven while they read the mail
// don't keep out the remailer's next key once they are silent for a day.
func TestKeysBoundedSilent(t *testing.T) {
	for silent, want := range map[time.Duration]bool{time.Hour: false, 25 * time.Hour: true} {
		st := pinned(now.Add(-30 * time.Hour))
		rem := st.Remailers["yamn@mixmin.net"]
		SetProven(rem.Keys[pk(yamnLine).KeyID], now)
		for i, l := range keyLines(rem.Address, "2026-10-21", 1, MaxKeys) {
			k := key(l, now.Add(-28*time.Hour), store.KeyStateQuarantined)
			if i == 0 { // the first one as a normal rotation, on an older request
				k = key(l, now.Add(-29*time.Hour), store.KeyStateActive)
			}
			SetProven(k, now.Add(-silent))
			rem.Keys[k.KeyID] = k
		}
		if res := apply(st, rem.Address, now, yamnNext); (rem.Keys[pk(yamnNext).KeyID] != nil) != want {
			t.Errorf("silent for %v: %v", silent, res)
		}
		for _, l := range keyLines(rem.Address, "2026-10-21", 100, 2*MaxKeys) {
			k := key(l, now.Add(-28*time.Hour), store.KeyStateQuarantined)
			SetProven(k, now.Add(-25*time.Hour))
			rem.Keys[k.KeyID] = k
		}
		if ks := Pingable(rem, now, cfg.Retention); len(ks) != 2*MaxKeys || !slices.Contains(ks, rem.Keys[pk(yamnLine).KeyID]) {
			t.Errorf("silent for %v: the current key isn't pinged: %v", silent, ks)
		}
	}
}

// TestKeysRejectedNick: keys that name a nick the operator rejected aren't
// stored, and the rejection is remembered as long as they come.
func TestKeysRejectedNick(t *testing.T) {
	st := pinned(now.Add(-6 * time.Hour))
	rem := st.Remailers["yamn4@mixmin.net"]
	st.Pending = []store.PendingChange{{Address: rem.Address, Kind: store.PendingNickChange, Old: "yamn4", New: "yamn", LastSeen: now.Add(-6 * time.Hour), Rejected: true}}
	tok := now.Add(-time.Hour)
	res := apply(st, rem.Address, tok, keyLines(rem.Address, "2026-10-22", 1, 50)...)
	if len(rem.Keys) != 1 || !hasResult(res, fmt.Sprintf("%032x", 1), Rejected, "rejected by the operator") ||
		len(st.Pending) != 1 || !st.Pending[0].LastSeen.Equal(tok) {
		t.Errorf("%d keys, pending %v", len(rem.Keys), st.Pending)
	}
	// Sent again, it doesn't show that the remailer is alive.
	rem.TTL = 1
	if apply(st, rem.Address, tok, keyLines(rem.Address, "2026-10-22", 1, 1)...); rem.TTL != 1 {
		t.Error("a replay restored the TTL")
	}
}

// TestChangesBounded: the same for nick changes.
func TestChangesBounded(t *testing.T) {
	st := pinned(now.Add(-6 * time.Hour))
	rem := st.Remailers["yamn4@mixmin.net"]
	flood := func(tok time.Time, seed int) {
		for i := range 50 {
			ApplyConfReply(st, rem, conf(fmt.Sprintf("n%d", seed+i), rem.Address), tok, tok, now, cfg)
		}
	}
	stolen := now.Add(-5 * time.Hour)
	flood(stolen, 0)
	if len(st.Pending) != MaxChanges {
		t.Fatalf("%d nick changes", len(st.Pending))
	}
	ApplyConfReply(st, rem, conf("mix4", rem.Address), now.Add(-3*time.Hour), now, now, cfg)
	flood(stolen, 100)
	if findPending(st, rem.Address, store.PendingNickChange, "mix4") == nil || len(st.Pending) != MaxChanges {
		t.Errorf("the later change is gone: %v", st.Pending)
	}
}

// TestSuggestionsBounded: a conf reply listing thousands of addresses, each
// twice, stores at most MaxSuggestions and gives one result per address
// stored plus one for the rest.
func TestSuggestionsBounded(t *testing.T) {
	st := newState()
	rem := st.Remailers["yamn4@mixmin.net"]
	c := conf("yamn4", "yamn4@mixmin.net")
	for i := range 2 * MaxSuggestions {
		s := pk(victorLine).SummaryLine
		s.Nick, s.Address = fmt.Sprintf("n%d", i), fmt.Sprintf("r%d@example.org", i)
		c.Supported = append(c.Supported, s, s)
	}
	tok := now.Add(-time.Hour)
	res := ApplyConfReply(st, rem, c, tok, tok, now, cfg)
	if len(st.Prospective) != MaxSuggestions || len(res) > MaxSuggestions+3 ||
		!hasResult(res, "", Ignored, fmt.Sprintf("%d more addresses not suggested", MaxSuggestions)) {
		t.Errorf("%d suggestions, %d results: %v", len(st.Prospective), len(res), res[len(res)-1])
	}
	// a known suggestion is still updated when the limit is reached
	later := now.Add(time.Minute)
	res = ApplyConfReply(st, rem, c, tok.Add(time.Hour), tok, later, cfg)
	if s := st.Prospective["r0@example.org"]; len(s) != 1 || !s[0].Time.Equal(later) || len(st.Prospective) != MaxSuggestions {
		t.Errorf("suggestion r0: %v", s)
	}
	if !hasResult(res, "", Ignored, fmt.Sprintf("%d more addresses", MaxSuggestions)) {
		t.Errorf("second reply: %v", res[len(res)-1])
	}
}

func TestApplyConfReply(t *testing.T) {
	st := newState()
	rem := st.Remailers["yamn4@mixmin.net"]
	tok := now.Add(-time.Hour)
	res := ApplyConfReply(st, rem, conf("yamn4", "yamn4@mixmin.net", victorLine, yamn4Line,
		"frell frell@frell.eu.org 1234567890abcdef1234567890abcdef 4:0.2.7 M 2026-10-20 2026-11-03"),
		tok, tok.Add(time.Minute), now, cfg)
	if rem.Nick != "yamn4" || rem.Conf == nil || !rem.Conf.LastUpdate.Equal(tok) || !rem.Conf.Received.Equal(tok.Add(time.Minute)) ||
		rem.Conf.Type != "Mixmaster 4:0.2.7" || !hasResult(res, "", Accepted, "conf") {
		t.Fatalf("%v %+v", res, rem.Conf)
	}
	if s := st.Prospective["frell@frell.eu.org"]; len(s) != 1 || s[0].Source != "yamn4" || s[0].Reason != "supported by yamn4" || len(st.Prospective) != 1 {
		t.Errorf("suggestions %v", st.Prospective)
	}

	// replay
	res = ApplyConfReply(st, rem, conf("other", "yamn4@mixmin.net"), tok, now, now, cfg)
	if !hasResult(res, "", Ignored, "replay") || len(st.Pending) != 0 {
		t.Errorf("replay: %v", res)
	}

	// DontExpire survives an update
	rem.Conf.DontExpire = true
	ApplyConfReply(st, rem, conf("yamn4", "yamn4@mixmin.net"), tok.Add(time.Hour), now, now, cfg)
	if !rem.Conf.DontExpire || !rem.Conf.LastUpdate.Equal(tok.Add(time.Hour)) {
		t.Errorf("%+v", rem.Conf)
	}

	// another nick: pending, conf not stored
	res = ApplyConfReply(st, rem, conf("mix4", "yamn4@mixmin.net"), tok.Add(2*time.Hour), now, now, cfg)
	if !hasResult(res, "", Quarantined, "not the pinned nick") || rem.Conf.Nick != "yamn4" || rem.Nick != "yamn4" ||
		findPending(st, rem.Address, store.PendingNickChange, "mix4") == nil {
		t.Errorf("nick: %v %+v", res, rem.Conf)
	}

	// another address: nothing changes, and it's no sign of life
	rem.Status, rem.TTL = store.StatusDead, 0
	pending, suggested := len(st.Pending), len(st.Prospective)
	res = ApplyConfReply(st, rem, conf("yamn4", "yamn5@mixmin.net", "new new@example.org 1234567890abcdef1234567890abcdef 4:0.2.7 M 2026-10-20 2026-11-03"),
		tok.Add(3*time.Hour), now, now, cfg)
	if len(res) != 1 || !hasResult(res, "", Rejected, "names another address: yamn5@mixmin.net") || len(st.Pending) != pending || len(st.Prospective) != suggested ||
		rem.Address != "yamn4@mixmin.net" || st.Remailers["yamn5@mixmin.net"] != nil || !rem.Conf.LastUpdate.Equal(tok.Add(time.Hour)) ||
		rem.Status != store.StatusDead || rem.TTL != 0 {
		t.Errorf("address: %v %+v", res, rem)
	}
	// nor is one with another nick
	ApplyConfReply(st, rem, conf("mix4", "yamn4@mixmin.net"), tok.Add(3*time.Hour), now, now, cfg)
	if rem.Status != store.StatusDead || rem.TTL != 0 {
		t.Errorf("another nick restored: %+v", rem)
	}
	ApplyConfReply(st, rem, conf("yamn4", "yamn4@mixmin.net"), tok.Add(4*time.Hour), now, now, cfg)
	if rem.Status != store.StatusActive || rem.TTL != store.DefaultTTL {
		t.Errorf("a good conf didn't restore: %+v", rem)
	}

	// a nick taken by another remailer, and a long one
	st = pinned(tok)
	rem = st.Remailers["yamn4@mixmin.net"]
	res = ApplyConfReply(st, rem, conf("yamn", "yamn4@mixmin.net"), now, now, now, cfg)
	if !hasResult(res, "", Quarantined, "pinned to yamn@mixmin.net") || rem.Conf != nil {
		t.Errorf("taken: %v", res)
	}
	res = ApplyConfReply(st, rem, conf("abcdefghijklm", "yamn4@mixmin.net"), now, now, now, cfg)
	if !hasResult(res, "", Quarantined, "longer than 12") || rem.Conf != nil {
		t.Errorf("long: %v", res)
	}
	if ApplyConfReply(st, rem, nil, now, now, now, cfg) != nil {
		t.Error("nil conf")
	}
}

// TestForgedConf: whoever saw a request can answer it with other options,
// such as "testing", which hides a remailer.  They are stored once a second
// reply says the same, with none in between that says what is stored.
func TestForgedConf(t *testing.T) {
	st := newState()
	rem := st.Remailers["yamn4@mixmin.net"]
	listed, hidden := conf("yamn4", rem.Address), conf("yamn4", rem.Address)
	hidden.Caps = strings.Replace(hidden.Caps, "middle", "middle testing", 1)
	for i, r := range []struct {
		conf *replies.ConfReply
		min  int    // token time
		want string // caps stored after it
	}{
		{listed, 0, listed.Caps}, // the first conf
		{hidden, 60, listed.Caps},
		{listed, 60, listed.Caps}, // the remailer's own reply to that request
		{hidden, 120, listed.Caps},
		{hidden, 120, listed.Caps}, // sent again
		{hidden, 149, listed.Caps}, // not 30 min apart
		{hidden, 150, hidden.Caps},
		{listed, 180, hidden.Caps},
		{listed, 210, listed.Caps},
	} {
		tok := now.Add(time.Duration(r.min-300) * time.Minute)
		res := ApplyConfReply(st, rem, r.conf, tok, tok, now, cfg)
		if rem.Conf.Caps != r.want || hasResult(res, "", Accepted, "conf") != (r.conf.Caps == r.want) {
			t.Errorf("reply %d: %v, stored %s", i, res, rem.Conf.Caps)
		}
	}
	// A remailer that comes back with other options is alive at once, but
	// not from the same reply again.
	for i, want := range []string{store.StatusActive, store.StatusTTLTimeout} {
		rem.Status = store.StatusTTLTimeout
		ApplyConfReply(st, rem, hidden, now, now, now, cfg)
		if rem.Status != want || rem.Conf.Caps != listed.Caps {
			t.Errorf("back, reply %d: %s, stored %s", i, rem.Status, rem.Conf.Caps)
		}
	}
}

func TestSightingsFrequentReplies(t *testing.T) {
	// a quarantined key in replies every 5 min, as on the testnet: one
	// sighting per 30 min, not stuck at one
	st := pinned(now.Add(-3 * time.Hour))
	tok := now.Add(-2 * time.Hour)
	for m := 0; m <= 60; m += 5 {
		apply(st, "yamn@virebent.art", tok.Add(time.Duration(m)*time.Minute), victorNext)
	}
	k := st.Remailers["yamn@virebent.art"].Keys[pk(victorNext).KeyID]
	if k.Sightings != 3 {
		t.Errorf("%d sightings, want 3", k.Sightings)
	}

	// state written before SightedAt: the first sighting is FirstSeen
	k.Sightings, k.SightedAt, k.LastSeen = 1, time.Time{}, tok.Add(60*time.Minute)
	apply(st, "yamn@virebent.art", tok.Add(65*time.Minute), victorNext)
	if k.Sightings != 2 || !k.SightedAt.Equal(tok.Add(65*time.Minute)) {
		t.Errorf("old state: %+v", k)
	}
}
