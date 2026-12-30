package mailin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-while/go-echolot/internal/token"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestDeliver(t *testing.T) {
	maildir := filepath.Join(t.TempDir(), "Maildir") // created by Deliver
	rcpt := addr(t, token.KindKey, 7, t0.Add(-time.Hour))
	in := "From remailer@remailer.example Thu Oct 22 11:59:00 2026\nDelivered-To: pinger@pinger.example.org\nTo: x@y\n\nbody\n"
	p, err := Deliver(maildir, strings.NewReader(in), envOf(map[string]string{"ORIGINAL_RECIPIENT": rcpt}), t0)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p) != filepath.Join(maildir, "new") {
		t.Errorf("path %s", p)
	}
	name := filepath.Base(p)
	if strings.HasPrefix(name, ".") || strings.ContainsAny(name, "/:") || !strings.HasPrefix(name, "1792670400.M0P") {
		t.Errorf("name %q", name)
	}
	got, _ := os.ReadFile(p)
	want := "X-Original-To: " + rcpt + "\nDelivered-To: pinger@pinger.example.org\nTo: x@y\n\nbody\n"
	if string(got) != want {
		t.Errorf("content %q\nwant %q", got, want)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 || !fi.ModTime().Equal(t0) {
		t.Errorf("mode %v mtime %v", fi.Mode(), fi.ModTime())
	}
	for _, sub := range []string{"cur", "new", "tmp"} {
		if fi, err := os.Stat(filepath.Join(maildir, sub)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", sub, fi, err)
		}
	}
	if n := listDir(t, filepath.Join(maildir, "tmp")); len(n) != 0 {
		t.Errorf("tmp/ has %v", n)
	}

	// The scanner handles it.
	e := newEnv(t)
	e.s.Maildir = maildir
	if res := e.scan(t); res != (Result{Handled: 1}) || e.h.calls[0].tok.ID != 7 {
		t.Errorf("scan %+v", res)
	}
}

func TestDeliverOriginalTo(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		env      map[string]string
		want     string
	}{
		{"kept", "x-original-to:  A@B.example\nTo: z\n\nb\n",
			map[string]string{"ORIGINAL_RECIPIENT": "a@b.example"},
			"x-original-to:  A@B.example\nTo: z\n\nb\n"},
		{"sender's own does not hide ours", "X-Original-To: forged@example\nTo: z\n\nb\n",
			map[string]string{"ORIGINAL_RECIPIENT": "a@b.example"},
			"X-Original-To: a@b.example\nX-Original-To: forged@example\nTo: z\n\nb\n"},
		{"recipient fallback", "To: z\n\nb\n", map[string]string{"RECIPIENT": "r@b.example"},
			"X-Original-To: r@b.example\nTo: z\n\nb\n"},
		{"crlf", "To: z\r\n\r\nb\r\n", map[string]string{"ORIGINAL_RECIPIENT": "a@b.example"},
			"X-Original-To: a@b.example\r\nTo: z\r\n\r\nb\r\n"},
		{"none", "To: z\n\nb\n", nil, "To: z\n\nb\n"},
		{"lf injection", "To: z\n\nb\n", map[string]string{"ORIGINAL_RECIPIENT": "a@b\nBcc: victim@example"}, "To: z\n\nb\n"},
		{"cr injection", "To: z\n\nb\n", map[string]string{"ORIGINAL_RECIPIENT": "a@b\rFrom: x"}, "To: z\n\nb\n"},
		{"nul", "To: z\n\nb\n", map[string]string{"ORIGINAL_RECIPIENT": "a@b\x00"}, "To: z\n\nb\n"},
		{"too long", "To: z\n\nb\n", map[string]string{"ORIGINAL_RECIPIENT": strings.Repeat("a", 1000) + "@b"}, "To: z\n\nb\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Deliver(t.TempDir(), strings.NewReader(tc.in), envOf(tc.env), t0)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(p)
			if string(got) != tc.want {
				t.Errorf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// TestDeliverOversize: a mail over MaxSize is no error, which would make the
// MTA bounce it to whoever its sender names.  It stays too large, also
// without its "From " line and though the rest isn't kept.
func TestDeliverOversize(t *testing.T) {
	to := envOf(map[string]string{"ORIGINAL_RECIPIENT": "a@b"})
	exact := "To: z\n\n" + strings.Repeat("x", MaxSize-7)
	for _, tc := range []struct {
		name, mail string
		env        func(string) string
		oversized  bool
	}{
		{"exactly MaxSize", exact, nil, false},
		{"too large with the header added", exact, to, true},
		{"far too large", "From x\n" + exact + exact, to, true},
		{"too large, with a From line", "From x\n" + exact, nil, true},
	} {
		in := strings.NewReader(tc.mail)
		p, err := Deliver(t.TempDir(), in, tc.env, t0)
		if err != nil || in.Len() != 0 {
			t.Errorf("%s: %v, %d bytes not read", tc.name, err, in.Len())
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || (fi.Size() > MaxSize) != tc.oversized || fi.Size() > MaxSize+1000 {
			t.Errorf("%s: %d bytes, %v", tc.name, fi.Size(), err)
		}
	}
}

func TestDeliverUnique(t *testing.T) {
	maildir := t.TempDir()
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p, err := Deliver(maildir, strings.NewReader("To: z\n\nb\n"), nil, t0)
		if err != nil {
			t.Fatal(err)
		}
		if seen[p] {
			t.Fatalf("name %s twice", p)
		}
		seen[p] = true
	}
}

func TestHasHeader(t *testing.T) {
	data := []byte("Subject: x\nX-Original-To:\n a@b\nTo: c\n\nX-Original-To: body@x\n")
	if !hasHeader(data, "x-original-to", "A@B") {
		t.Error("folded header not found")
	}
	if hasHeader(data, "X-Original-To", "body@x") {
		t.Error("found a body line")
	}
}
