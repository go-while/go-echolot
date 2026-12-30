package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-while/go-echolot/internal/store"
)

// testConfig writes a config with everything under a temp dir.
func testConfig(t *testing.T) (path, stateDir string) {
	dir := t.TempDir()
	stateDir = filepath.Join(dir, "state")
	path = filepath.Join(dir, "config.ini")
	ini := fmt.Sprintf("[pinger]\nsitename = t\naddress = pinger@pinger.example.org\noperator_address = remops@example.org\n[paths]\nstate_dir = %s\nresults_dir = %s\n",
		stateDir, filepath.Join(dir, "www"))
	if err := os.WriteFile(path, []byte(ini), 0o644); err != nil {
		t.Fatal(err)
	}
	return path, stateDir
}

func TestImportWithoutSecret(t *testing.T) {
	cfg, _ := testConfig(t)
	dir := t.TempDir()
	meta := filepath.Join(dir, "metadata.json")
	if err := os.WriteFile(meta, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCmd("import-echolot", "--config", cfg, "--metadata", meta, "--datadir", dir)
	if code != 0 || !strings.Contains(out, "secret not imported") || strings.Contains(out, "tokens are accepted") {
		t.Errorf("import: %d %q %q", code, out, errOut)
	}
	// Opening the daemon must still work without legacy replies.
	if code, _, errOut := runCmd("buildkeys", "--config", cfg); code != 0 {
		t.Errorf("buildkeys after import: %d %q", code, errOut)
	}
}

func TestStateCommands(t *testing.T) {
	cfg, _ := testConfig(t)
	code, out, errOut := runCmd("add", "--config", cfg, "yamn@virebent.art", "victor")
	if code != 0 || !strings.Contains(out, "added yamn@virebent.art (id 1), nick victor pinned") {
		t.Fatalf("add: %d %q %q", code, out, errOut)
	}
	code, _, errOut = runCmd("add", "--config", cfg, "yamn@virebent.art")
	if code != 1 || !strings.Contains(errOut, "already known") {
		t.Errorf("add twice: %d %q", code, errOut)
	}
	runCmd("disable", "--config", cfg, "yamn@virebent.art")
	code, out, _ = runCmd("status", "--config", cfg)
	if code != 0 || !strings.Contains(out, "victor yamn@virebent.art  id 1  disabled") {
		t.Errorf("status: %d %q", code, out)
	}
	code, out, _ = runCmd("keys", "--config", cfg, "yamn@virebent.art")
	if code != 0 || !strings.Contains(out, "victor") {
		t.Errorf("keys: %d %q", code, out)
	}
	if code, _, _ := runCmd("keys", "--config", cfg); code != 2 {
		t.Errorf("keys without address: %d", code)
	}
	if code, _, _ := runCmd("buildkeys", "--config", cfg, "x"); code != 2 {
		t.Errorf("buildkeys with an argument: %d", code)
	}
	if code, _, _ := runCmd("sendchainpings", "--config", cfg); code != 2 {
		t.Errorf("sendchainpings without arguments: %d", code)
	}
	if code, out, errOut := runCmd("buildkeys", "--config", cfg); code != 0 || !strings.Contains(out, "keyrings built") {
		t.Errorf("buildkeys: %d %q %q", code, out, errOut)
	}
	// A failed write is an error, not "built" (GE-13c): results_dir is
	// a file now.
	www := filepath.Join(filepath.Dir(cfg), "www")
	os.RemoveAll(www)
	os.WriteFile(www, nil, 0o644)
	if code, out, errOut := runCmd("buildkeys", "--config", cfg); code != 1 || !strings.HasPrefix(out, "error: ") {
		t.Errorf("buildkeys into a file: %d %q %q", code, out, errOut)
	}
}

// TestSpoolWhileRunning: with the state dir locked (as by the daemon), a
// command is checked, spooled, and the lock holder gets SIGHUP.
func TestSpoolWhileRunning(t *testing.T) {
	cfg, stateDir := testConfig(t)
	st, err := store.Open(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Held by another command, not a daemon: no spool, no signal.
	if code, _, errOut := runCmd("add", "--config", cfg, "yamn@virebent.art"); code != 1 || !strings.Contains(errOut, "try again") {
		t.Errorf("lock held by a command: %d %q", code, errOut)
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP) // the "daemon" is this process
	defer signal.Stop(hup)
	if err := st.MarkDaemon(); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCmd("add", "--config", cfg, "yamn@virebent.art")
	if code != 0 || !strings.Contains(out, fmt.Sprintf("queued for the running daemon (pid %d)", os.Getpid())) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	select {
	case <-hup:
	case <-time.After(5 * time.Second):
		t.Error("no SIGHUP")
	}
	files, _ := filepath.Glob(filepath.Join(stateDir, "commands", "*.json"))
	if len(files) != 1 {
		t.Errorf("spool: %v", files)
	}
	// A bad command is refused at once, not spooled.
	if code, _, errOut := runCmd("delete", "--config", cfg, "nosuch@x.org"); code != 1 || !strings.Contains(errOut, "not a known remailer") {
		t.Errorf("bad command: %d %q", code, errOut)
	}
}

// TestApproveAsksConf: without a daemon too, an approved nick asks for the conf
// that names it.  If mail isn't set up right, nothing is approved.
func TestApproveAsksConf(t *testing.T) {
	cfg, stateDir := testConfig(t)
	sendmail, mails := filepath.Join(t.TempDir(), "sendmail"), filepath.Join(t.TempDir(), "mails")
	os.WriteFile(sendmail, []byte("#!/bin/sh\ncat >> "+mails+"\n"), 0o755)
	ini, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, fmt.Appendf(ini, "[mail]\nsendmail = %s\n", sendmail), 0o644)
	runCmd("add", "--config", cfg, "yamn@virebent.art", "victor")
	st, err := store.Open(stateDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Update(func(s *store.State) error {
		s.Pending = []store.PendingChange{{Address: "yamn@virebent.art", Kind: store.PendingNickChange, Old: "victor", New: "victor2"}}
		return nil
	})
	st.Close()
	broken := filepath.Join(t.TempDir(), "config.ini")
	os.WriteFile(broken, fmt.Appendf(ini, "[mail]\nmethod = smtp\nsmtp_relay = localhost\nusername = u\npassword_file = %s\n", mails), 0o644)
	if code, out, errOut := runCmd("approve", "--config", broken, "yamn@virebent.art", "victor2"); code != 1 || !strings.Contains(errOut, mails) {
		t.Errorf("without the password file: %d %q %q", code, out, errOut)
	}
	code, out, errOut := runCmd("approve", "--config", cfg, "yamn@virebent.art", "victor2")
	if data, _ := os.ReadFile(mails); code != 0 || !strings.Contains(string(data), "remailer-conf") {
		t.Errorf("%d %q %q, mails:\n%s", code, out, errOut, data)
	}
}

// TestInterrupt: Ctrl-C ends a command that sends mail, and its sendmail.
func TestInterrupt(t *testing.T) {
	cfg, _ := testConfig(t)
	sendmail, pidFile := filepath.Join(t.TempDir(), "sendmail"), filepath.Join(t.TempDir(), "pid")
	os.WriteFile(sendmail, []byte("#!/bin/sh\necho $$ > "+pidFile+"\nkill -INT $PPID\nexec sleep 30\n"), 0o755)
	f, _ := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0)
	fmt.Fprintf(f, "[mail]\nsendmail = %s\n", sendmail)
	f.Close()
	runCmd("add", "--config", cfg, "yamn@virebent.art")
	code, out, errOut := runCmd("getkeyconf", "--config", cfg)
	pid := 0
	b, _ := os.ReadFile(pidFile)
	fmt.Sscanln(string(b), &pid)
	if pid == 0 || code != 1 || syscall.Kill(pid, 0) != syscall.ESRCH {
		t.Errorf("exit %d %q %q, sendmail (pid %d): %v", code, out, errOut, pid, syscall.Kill(pid, 0))
	}
}

func TestDeliver(t *testing.T) {
	cfg, stateDir := testConfig(t)
	defer func() { stdin = os.Stdin }()
	stdin = strings.NewReader("From: a@b\nSubject: x\n\nhello\n")
	if code, _, errOut := runCmd("deliver", "--config", cfg); code != 0 {
		t.Fatalf("deliver: %d %q", code, errOut)
	}
	files, _ := filepath.Glob(filepath.Join(stateDir, "Maildir", "new", "*"))
	if len(files) != 1 {
		t.Errorf("Maildir: %v", files)
	}
	stdin = strings.NewReader(strings.Repeat("x", 2<<20)) // left to the scanner: no bounce
	if code, _, _ := runCmd("deliver", "--config", cfg); code != 0 {
		t.Errorf("oversized: exit %d, want 0", code)
	}
	if code, _, _ := runCmd("deliver", "--config", filepath.Join(t.TempDir(), "nosuch.ini")); code != 75 {
		t.Errorf("no config: exit %d, want 75", code)
	}
}
