package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSummary makes an hourly log with run itself, so the summary reads
// what report and rotations really print.
func TestSummary(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	alpha, _ := key("alpha", 1)
	old, _ := key("gamma", 2)
	rot, rotID := key("gamma", 3)
	late, lateID := key("beta", 4)
	mlist2 := strings.Replace(mlistB, "1:20    ???????????+   95.0%", "1:06    ???????????+   98.5%", 1)
	t0 := time.Date(2026, 12, 1, 0, 25, 0, 0, time.UTC)
	hourly := func(theirs string, from, to int) string {
		var log, errb bytes.Buffer
		for h := from; h < to; h++ {
			ours, peer := []string{alpha, old}, []string{alpha, old, late}
			if h >= 5 {
				ours = []string{alpha, rot, late} // beta's key 5 h after theirs
			}
			if h >= 12 {
				peer = []string{alpha, rot, late} // gamma's 7 h after ours
			}
			at := t0.Add(time.Duration(h) * time.Hour)
			log.WriteString("=== " + at.Format("2006-01-02 15:04") + " UTC\n")
			run([]string{"-state", state, dir(t, mlistA, pubring(ours...)), dir(t, theirs, pubring(peer...))}, nil, &log, &errb, at)
			log.WriteString("exit 1\n\n")
		}
		if errb.Len() > 0 {
			t.Fatal(errb.String())
		}
		return log.String()
	}
	good := hourly(mlist2, 0, 24)
	now := t0.Add(24*time.Hour - time.Minute)
	sum := func(log string, now time.Time) (int, string) {
		var out, errb bytes.Buffer
		code := run([]string{"-summary", "1"}, strings.NewReader(log), &out, &errb, now)
		return code, out.String() + errb.String()
	}

	// A run before the period, whose rows would fail, doesn't count.
	before := "=== 2026-11-30 00:25 UTC\n! alpha          10.0%   99.0%  -89.0     :03    :04  -25%  same\n"
	code, got := sum(before+good, now)
	if code != 0 {
		t.Errorf("exit %d", code)
	}
	for _, want := range []string{
		"24 of 24 hours compared",
		"  alpha           24      +1.0    -1 min   -25%  0% of runs",
		"  beta            24      +0.0         -      -  20% of runs",
		"  gamma           24      +0.5    -1 min    -2%  29% of runs",
		"1 ours first (by 7 to 7 h, median 7 h), 0 only ours, 1 theirs first or only theirs",
		"  beta " + lateID[:8] + ": theirs first by 5 h",
		"PASS (",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "gamma "+rotID[:8]) {
		t.Errorf("a key ours listed first is listed:\n%s", got)
	}

	// A median of 2.0 points (of -4.3 and 8.3) is within the bounds, a
	// missing pubring.mix is no match, and a very long line is read.
	edge := "=== 2026-12-01 00:25 UTC\n  alpha          85.7%   90.0%   -4.3     :03    :04  -25%  \n" +
		"=== 2026-12-01 01:25 UTC\n! alpha           8.3%   -0.0%   +8.3     :03    :04  -25%  \n" +
		"only in theirs: " + strings.Repeat("x, ", 100_000) + "y\n"
	if _, got := sum(edge, now); !strings.Contains(got, "  alpha            2      +2.0    -1 min   -25%  -\n") {
		t.Errorf("edge cases:\n%s", got)
	}

	// Too few hours.
	if code, got := sum(good, now.Add(6*time.Hour)); code != 1 || !strings.Contains(got, "18 of 24 hours") || !strings.Contains(got, "FAIL (") {
		t.Errorf("6 hours missing: exit %d\n%s", code, got)
	}
	// gamma's uptime is 4 points and its latency 15 min (19 %) off.
	if code, got := sum(hourly(mlistB, 0, 24), now); code != 1 || !strings.Contains(got, "! gamma           24      +4.0   -15 min   -19%") {
		t.Errorf("gamma off: exit %d\n%s", code, got)
	}
}
