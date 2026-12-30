package store

import (
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/go-while/go-echolot/internal/civil"
)

// StateVersion is the version of state.json this code reads and writes.
const StateVersion = 1

// Defaults of a new remailer (E:Storage/File.pm, design §8.5).
const (
	DefaultTTL             = 5 // conf requests without a reply until "ttl timeout"
	DefaultResurrectionTTL = 8 // weekly checks in "ttl timeout" until "dead"
)

// Remailer states (Remailer.Status), as Echolot's.
const (
	StatusActive       = "active"
	StatusTTLTimeout   = "ttl timeout"
	StatusDead         = "dead"
	StatusNotARemailer = "disabled: not a remailer"
	StatusDisabled     = "disabled"
)

// Key states (Key.State).
const (
	KeyStateActive      = "active"
	KeyStateQuarantined = "quarantined"
	KeyStateRejected    = "rejected"
)

// Kinds of quarantined change (PendingChange.Kind).
const (
	PendingKeyChange  = "key"
	PendingNickChange = "nick"
)

// State is everything in state.json (design §5.1).  Pings are in the
// journal, not here.
type State struct {
	Version     int                         `json:"version"`
	MaxID       int                         `json:"max_id"`                // highest Remailer.ID given out
	Remailers   map[string]*Remailer        `json:"remailers"`             // by address
	Prospective map[string][]Suggestion     `json:"prospective,omitempty"` // by address
	Pending     []PendingChange             `json:"pending,omitempty"`     // quarantined changes
	Fromlines   map[string]map[int]Fromline `json:"fromlines,omitempty"`   // address -> with_from -> line (phase 3)
	// Signed is the newest signature timestamp (Unix seconds) per signing
	// key and file, "<KEYID>/<file>" (design §9.5): saved before the
	// signature is published, so timestamps never go backwards, also
	// after a restart.
	Signed map[string]int64 `json:"signed,omitempty"`
	// Health is what the self-monitoring keeps across restarts (§10.2).
	Health *Health `json:"health,omitempty"`
}

// Health is what the self-monitoring keeps across restarts (design
// §10.2): a restart mustn't hide a bounce, a peer that is down, or send
// the same notification mail again.
type Health struct {
	Bounces  map[string]time.Time   `json:"bounces,omitempty"`  // remailer address -> last bounce received
	Peers    map[string]*PeerStatus `json:"peers,omitempty"`    // by [peer <name>]
	Notified map[string]Notice      `json:"notified,omitempty"` // check name -> the last mail about it
	// ReplyClock: pings sent before it count from it.  Set at the start
	// of the daemon, unless no ping reply came since the last start.
	ReplyClock time.Time `json:"reply_clock,omitzero"`
	// DailySent: when the last daily status mail was sent.
	DailySent time.Time `json:"daily_sent,omitzero"`
}

// PeerStatus is what the last fetches of a peer pinger's files found.
type PeerStatus struct {
	Checked   time.Time `json:"checked"`            // the last attempt
	Generated time.Time `json:"generated,omitzero"` // Generated: of its mlist2.txt at the last good fetch
	Err       string    `json:"err,omitempty"`      // the last attempt's error
	Keys      []string  `json:"keys,omitempty"`     // its keys that differ from ours, at the last good pubring fetch
	KeysErr   string    `json:"keys_err,omitempty"` // the last pubring fetch's error
}

// Notice is the last notification mail about a check.
type Notice struct {
	State string    `json:"state"` // ok, warn, crit
	Sent  time.Time `json:"sent"`
}

// HealthState returns st.Health, made if needed, with its maps.
func (st *State) HealthState() *Health {
	if st.Health == nil {
		st.Health = &Health{}
	}
	h := st.Health
	if h.Bounces == nil {
		h.Bounces = map[string]time.Time{}
	}
	if h.Peers == nil {
		h.Peers = map[string]*PeerStatus{}
	}
	if h.Notified == nil {
		h.Notified = map[string]Notice{}
	}
	return h
}

// Remailer is one remailer address the pinger knows.
type Remailer struct {
	ID              int             `json:"id"` // stable; in tokens and thesaurus names
	Address         string          `json:"address"`
	Nick            string          `json:"nick"` // pinned nick; "" until the first accepted conf
	Status          string          `json:"status"`
	TTL             int             `json:"ttl"`
	ResurrectionTTL int             `json:"resurrection_ttl"`
	Fetch           bool            `json:"fetch"`
	PingIt          bool            `json:"pingit"`
	ShowIt          bool            `json:"showit"`
	Added           time.Time       `json:"added"`
	Conf            *Conf           `json:"conf,omitempty"`
	NewConf         *Conf           `json:"new_conf,omitempty"`  // a conf with other caps, from one reply so far (design §9.2)
	ConfAsked       time.Time       `json:"conf_asked,omitzero"` // when it was last asked for a second one like NewConf
	Keys            map[string]*Key `json:"keys,omitempty"`      // by keyid
	Pauses          Pauses          `json:"pauses,omitempty"`
}

// Pauses are the times in which the pinger didn't run for long, or no ping of
// any remailer came back: answers and confs don't age in them, and pings that
// were sent then and are still out don't count (§8.4).
type Pauses []Pause

// Pause is one of them.
type Pause struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Add adds the time from from until now, as one with those it overlaps.
func (ps *Pauses) Add(from, now time.Time) {
	*ps = slices.DeleteFunc(*ps, func(p Pause) bool {
		if p.To.Before(from) {
			return false
		}
		if p.From.Before(from) {
			from = p.From
		}
		return true
	})
	*ps = append(*ps, Pause{from.UTC(), now.UTC()})
}

// Contains reports whether t is in one of them.
func (ps Pauses) Contains(t time.Time) bool {
	return slices.ContainsFunc(ps, func(p Pause) bool { return !t.Before(p.From) && !t.After(p.To) })
}

// Conf is a remailer's last accepted remailer-conf reply.
type Conf struct {
	Nick       string    `json:"nick"`
	Type       string    `json:"type"`
	Caps       string    `json:"caps"`        // the whole $remailer{...} line
	LastUpdate time.Time `json:"last_update"` // token time of the request
	Received   time.Time `json:"received"`
	DontExpire bool      `json:"dont_expire,omitempty"`
}

// Key is a yamn key of a remailer.
type Key struct {
	KeyID        string     `json:"keyid"`
	Nick         string     `json:"nick"`
	Address      string     `json:"address"`
	Version      string     `json:"version"`
	Caps         string     `json:"caps"`
	Created      civil.Date `json:"created"`
	Expires      civil.Date `json:"expires"`
	MinCreated   civil.Date `json:"min_created,omitzero"` // the earliest dates it was stored with, if not the ones above
	MinExpires   civil.Date `json:"min_expires,omitzero"`
	PK           PublicKey  `json:"pk"`
	FirstSeen    time.Time  `json:"first_seen"` // token time of the first reply listing it
	LastSeen     time.Time  `json:"last_seen"`  // token time of the last reply listing it
	LastReceived time.Time  `json:"last_received"`
	Sightings    int        `json:"sightings"`
	SightedAt    time.Time  `json:"sighted_at,omitempty"` // token time of the last counted sighting; zero in old state
	ProvenAt     time.Time  `json:"proven_at"`            // first returned ping to this key; zero = not yet (§9.2)
	AnsweredAt   time.Time  `json:"answered_at,omitzero"` // when the newest ping that came back was sent
	State        string     `json:"state"`
	// NewLine is a line for this key that says something else than the
	// fields above, from one reply so far, and its token time (§9.2).
	NewLine   string    `json:"new_line,omitempty"`
	NewLineAt time.Time `json:"new_line_at,omitzero"`
}

// PublicKey is a yamn public key.  It is hex in state.json.
type PublicKey [32]byte

// MarshalText writes the key as 64 hex digits.
func (k PublicKey) MarshalText() ([]byte, error) {
	return []byte(hex.EncodeToString(k[:])), nil
}

// UnmarshalText reads 64 hex digits.
func (k *PublicKey) UnmarshalText(b []byte) error {
	if len(b) != 2*len(k) {
		return fmt.Errorf("public key: want %d hex digits, got %d", 2*len(k), len(b))
	}
	_, err := hex.Decode(k[:], b)
	return err
}

// PendingChange is a quarantined change waiting for its time (key changes)
// or for the operator (design §9.2).  A rejected nick change is kept, with
// Rejected set, so the same change isn't quarantined again.
type PendingChange struct {
	Address  string    `json:"address"`
	Kind     string    `json:"kind"` // PendingKeyChange, PendingNickChange
	Old      string    `json:"old"`
	New      string    `json:"new"` // keyid or nick
	Since    time.Time `json:"since"`
	LastSeen time.Time `json:"last_seen"`          // nick changes: token time of the last reply showing New
	Rejected bool      `json:"rejected,omitempty"` // by the operator
}

// Suggestion is a reason to add an address, from another remailer's
// conf reply (design §9.3).
type Suggestion struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason"`
	Source string    `json:"source"`
}

// Fromline is what a remailer does to the From line (phase 3).
type Fromline struct {
	LastUpdate  time.Time `json:"last_update"`
	From        string    `json:"from"`
	DisclaimTop bool      `json:"disclaim_top"`
	DisclaimBot bool      `json:"disclaim_bot"`
}

func newState() *State {
	return &State{Version: StateVersion, Remailers: map[string]*Remailer{}}
}

// AddRemailer adds address with a new ID and Echolot's defaults: active,
// fetch, pingit and showit on.
func (st *State) AddRemailer(address string, now time.Time) (*Remailer, error) {
	if _, ok := st.Remailers[address]; ok {
		return nil, fmt.Errorf("%s is already known", address)
	}
	st.MaxID++
	r := &Remailer{
		ID:              st.MaxID,
		Address:         address,
		Status:          StatusActive,
		TTL:             DefaultTTL,
		ResurrectionTTL: DefaultResurrectionTTL,
		Fetch:           true,
		PingIt:          true,
		ShowIt:          true,
		Added:           now.UTC(),
	}
	st.Remailers[address] = r
	return r, nil
}

// RemailerByID returns the remailer with id, or nil.
func (st *State) RemailerByID(id int) *Remailer {
	for _, r := range st.Remailers {
		if r.ID == id {
			return r
		}
	}
	return nil
}
