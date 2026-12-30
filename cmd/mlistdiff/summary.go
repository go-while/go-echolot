package main

import (
	"bufio"
	"fmt"
	"io"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// minCoverage is the share of the period's hours that need a comparison
// for a pass.
const minCoverage = 0.9

const stampLayout = "2006-01-02 15:04"

// The lines of the hourly log (design §11-6): the "=== <time> UTC" that
// starts each run, and what report and rotations print.
var (
	runLine = regexp.MustCompile(`^=== (\d{4}-\d\d-\d\d \d\d:\d\d) UTC$`)
	rowLine = regexp.MustCompile(`^[! ] (\S+) +(-?[\d.]+)% +(-?[\d.]+)% +\S+ +(\S+) +(\S+) +\S+  (.*)$`)
	keyLine = regexp.MustCompile(`^  (\S+) +([0-9a-f]{8})  ours (.{16})  theirs (.{16})  `)
)

// deltas are one remailer's differences, ours minus theirs, one per run.
type deltas struct {
	runs                 int
	keyRuns, keysDiffer  int       // runs with both pubrings, and with other keys
	uptime, latency, pct []float64 // points, minutes, percent
}

// keyTimes is when each pinger first listed a key; zero: not yet.
type keyTimes struct{ ours, theirs time.Time }

// summary reads the hourly log of one peer and prints, for the last days
// days, each remailer's median differences and who listed new keys first.
// It reports whether all medians are within b and enough hours compared.
func summary(w io.Writer, log io.Reader, days int, b bounds, now time.Time) (bool, error) {
	from := now.Add(-time.Duration(days) * 24 * time.Hour)
	var at time.Time // the current run, zero if outside the period
	compared := map[time.Time]bool{}
	rows := map[string]*deltas{}
	keys := map[string]keyTimes{}
	latest := map[string]time.Time{} // the run keys[k] is from
	sc := bufio.NewScanner(log)
	sc.Buffer(nil, 2*maxFile) // "only in theirs:" named all of a file's remailers until 2026-12
	for sc.Scan() {
		line := sc.Text()
		if m := runLine.FindStringSubmatch(line); m != nil {
			t, err := time.Parse(stampLayout, m[1])
			if err != nil {
				return false, err
			}
			at = t
			if t.Before(from) || t.After(now) {
				at = time.Time{}
			}
			continue
		}
		if at.IsZero() {
			continue
		}
		if m := rowLine.FindStringSubmatch(line); m != nil {
			compared[at.Truncate(time.Hour)] = true
			d := rows[m[1]]
			if d == nil {
				d = &deltas{}
				rows[m[1]] = d
			}
			if err := d.add(m); err != nil {
				return false, fmt.Errorf("%q: %w", line, err)
			}
		} else if m := keyLine.FindStringSubmatch(line); m != nil {
			k := m[1] + " " + m[2]
			if !at.Before(latest[k]) {
				latest[k] = at
				keys[k] = keyTimes{parseStamp(m[3]), parseStamp(m[4])}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return false, err
	}

	hours := days * 24
	pass := float64(len(compared)) >= minCoverage*float64(hours)
	fmt.Fprintf(w, "last %d days, %s to %s UTC: %d of %d hours compared\n\n", days,
		from.UTC().Format(stampLayout), now.UTC().Format(stampLayout), len(compared), hours)
	fmt.Fprintf(w, "  %-12s %5s  %8s  %8s %6s  %s\n", "remailer", "runs", "uptime Δ", "lat Δ", "", "keys differ")
	for _, n := range slices.Sorted(maps.Keys(rows)) {
		d := rows[n]
		up, lat, pct := median(d.uptime), median(d.latency), median(d.pct)
		up = math.Round(20*up) / 20 // of one-decimal values: exact in 0.05 steps
		mark := " "
		if math.Abs(up) > b.rel || (math.Abs(pct) > b.latPct && math.Abs(lat) > b.latMin.Minutes()) {
			mark, pass = "!", false
		}
		latD, pctD := "-", "-"
		if len(d.latency) > 0 {
			latD, pctD = fmt.Sprintf("%+.0f min", lat), fmt.Sprintf("%+.0f%%", pct)
		}
		keysD := "-"
		if d.keyRuns > 0 {
			keysD = fmt.Sprintf("%d%% of runs", 100*d.keysDiffer/d.keyRuns)
		}
		fmt.Fprintf(w, "%s %-12s %5d  %+8.1f  %8s %6s  %s\n", mark, n, d.runs, up, latD, pctD, keysD)
	}
	summarizeKeys(w, keys, from)
	verdict := "PASS"
	if !pass {
		verdict = "FAIL"
	}
	fmt.Fprintf(w, "\n%s (medians, ours minus theirs: uptime within %.1f points; latency within %.0f%% or %s; at least %.0f%% of the hours compared)\n",
		verdict, b.rel, b.latPct, b.latMin, 100*minCoverage)
	return pass, nil
}

// add adds a rowLine match.
func (d *deltas) add(m []string) error {
	var up [2]float64
	var lat [2]time.Duration
	for i := range 2 {
		var err error
		if up[i], err = strconv.ParseFloat(m[2+i], 64); err != nil {
			return err
		}
		if lat[i], err = parseLatency(m[4+i]); err != nil {
			return err
		}
	}
	d.runs++
	d.uptime = append(d.uptime, up[0]-up[1])
	if lat[0] != noLatency && lat[1] != noLatency && lat[1] > 0 {
		diff := (lat[0] - lat[1]).Minutes()
		d.latency = append(d.latency, diff)
		d.pct = append(d.pct, 100*diff/lat[1].Minutes())
	}
	if m[6] != "" { // empty: a pubring.mix was missing
		d.keyRuns++
	}
	if strings.HasPrefix(m[6], "ours ") {
		d.keysDiffer++
	}
	return nil
}

// summarizeKeys prints who listed the keys first seen since from first,
// and lists those that ours didn't.
func summarizeKeys(w io.Writer, keys map[string]keyTimes, from time.Time) {
	var lead []float64 // hours ours was first by
	var onlyOurs int
	var others []string
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		t := keys[k]
		first := t.ours
		if first.IsZero() || (!t.theirs.IsZero() && t.theirs.Before(first)) {
			first = t.theirs
		}
		switch {
		case first.Before(from):
		case t.theirs.IsZero():
			onlyOurs++
		case t.ours.IsZero():
			others = append(others, k+": only theirs")
		case t.ours.Before(t.theirs):
			lead = append(lead, t.theirs.Sub(t.ours).Hours())
		default:
			others = append(others, fmt.Sprintf("%s: theirs first by %.0f h", k, t.ours.Sub(t.theirs).Hours()))
		}
	}
	fmt.Fprintf(w, "\nnew keys not listed by both in the same run: %d ours first", len(lead))
	if len(lead) > 0 {
		fmt.Fprintf(w, " (by %.0f to %.0f h, median %.0f h)", slices.Min(lead), slices.Max(lead), median(lead))
	}
	fmt.Fprintf(w, ", %d only ours, %d theirs first or only theirs\n", onlyOurs, len(others))
	for _, o := range others {
		fmt.Fprintln(w, "  "+o)
	}
}

func parseStamp(s string) time.Time {
	t, _ := time.Parse(stampLayout, s) // "-": zero
	return t
}

// median of v; 0 if v is empty.
func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Sorted(slices.Values(v))
	n := len(s)
	return (s[(n-1)/2] + s[n/2]) / 2
}
