package executor

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tb12as/kurogane/internal/hostfs"
)

func TestAllowlist(t *testing.T) {
	if err := Allowed("bash", []string{"-c", "id"}); err == nil {
		t.Fatal("bash must be denied")
	}
	if err := Allowed("systemctl", []string{"poweroff"}); err == nil {
		t.Fatal("systemctl poweroff must be denied")
	}
	if err := Allowed("systemctl", []string{"reload", "ssh"}); err != nil {
		t.Fatal(err)
	}
	if writable("/etc/../etc/shadow2") || writable("/home/bob/.bashrc") || !writable("/home/bob/.ssh/authorized_keys") {
		t.Fatal("path allowlist wrong")
	}
}

func TestUninstallAllowlist(t *testing.T) {
	ok := [][]string{
		append(append([]string{}, UninstallArgs...), "/usr/bin/kurogane", "uninstall", "--yes"),
		append(append([]string{}, UninstallArgs...), "/usr/local/bin/kurogane", "uninstall", "--yes", "--purge"),
	}
	for _, a := range ok {
		if err := Allowed("systemd-run", a); err != nil {
			t.Fatalf("%v denied: %v", a, err)
		}
	}
	bad := [][]string{
		append(append([]string{}, UninstallArgs...), "/tmp/kurogane", "uninstall", "--yes"),
		append(append([]string{}, UninstallArgs...), "/usr/bin/kurogane", "init", "--yes"),
		append(append([]string{}, UninstallArgs...), "/usr/bin/kurogane", "uninstall", "--yes", "--x"),
		append(append([]string{}, UninstallArgs...), "/usr/bin/kurogane", "uninstall", "--yes", "--purge", "x"),
		{"--unit=evil", "--collect", "--on-active=3", "/usr/bin/kurogane", "uninstall", "--yes"},
		{"/bin/sh", "-c", "id"},
		nil,
	}
	for _, a := range bad {
		if err := Allowed("systemd-run", a); err == nil {
			t.Fatalf("%v allowed", a)
		}
	}
}

func TestRemoteRoundTrip(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()

	a, b := net.Pipe()
	f := NewFake()
	f.Outputs["sshd -t -f /etc/ssh/x"] = "ok"
	go Serve(a, f)
	r := NewRemote(b)

	if err := r.WriteFile("/etc/ssh/sshd_config", []byte("Port 22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "etc/ssh/sshd_config"))
	if err != nil || string(got) != "Port 22\n" {
		t.Fatalf("write failed: %v %q", err, got)
	}
	if _, err := r.ReadFile("/nope"); !os.IsNotExist(err) {
		t.Fatalf("want not-exist, got %v", err)
	}
	out, err := r.Run(context.Background(), "sshd", "-t", "-f", "/etc/ssh/x")
	if err != nil || string(out) != "ok" {
		t.Fatalf("run: %v %q", err, out)
	}
	if err := r.WriteFile("/usr/bin/evil", nil, 0o755); err == nil {
		t.Fatal("write outside allowlist must fail")
	}
}

func TestLocalFileOps(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()
	var l Local
	if err := l.MkdirAll("/etc/ssh/sshd_config.d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := l.WriteFile("/etc/ssh/sshd_config.d/x.conf", []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := l.ReadFile("/etc/ssh/sshd_config.d/x.conf"); string(b) != "a" {
		t.Fatal("read back")
	}
	if err := l.Chmod("/etc/ssh/sshd_config.d/x.conf", 0o644); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove("/etc/ssh/sshd_config.d/x.conf"); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove("/etc/ssh/sshd_config.d/x.conf"); err != nil {
		t.Fatal("removing a missing file is not an error")
	}
	for _, bad := range []string{"/usr/bin/x", "relative", "/etc/passwd.d/../../x"} {
		if l.WriteFile(bad, nil, 0o600) == nil {
			t.Fatalf("write %s must be denied", bad)
		}
	}
	if l.Chown("/bin/sh", 0, 0) == nil || l.Remove("/bin/sh") == nil || l.MkdirAll("/usr/x", 0o755) == nil {
		t.Fatal("ops outside allowlist must be denied")
	}
	if _, err := l.Run(context.Background(), "rm", "-rf", "/"); err == nil {
		t.Fatal("rm must be denied")
	}
	out, err := l.Run(context.Background(), "uname", "-r")
	if err != nil || len(out) == 0 {
		t.Fatalf("uname: %v", err)
	}
	_, err = l.Run(context.Background(), "systemctl", "is-active", "kurogane-no-such-unit")
	if err == nil || ExitCode(err) <= 0 || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("want exit error, got %v", err)
	}
}

// a user must not be able to redirect root's writes by symlinking ~/.ssh elsewhere
func TestHomeSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()
	os.MkdirAll(filepath.Join(dir, "home/eve"), 0o755)
	os.MkdirAll(filepath.Join(dir, "etc/sudoers.d"), 0o755)
	if err := os.Symlink(filepath.Join(dir, "etc/sudoers.d"), filepath.Join(dir, "home/eve/.ssh")); err != nil {
		t.Fatal(err)
	}
	var l Local
	if err := l.WriteFile("/home/eve/.ssh/authorized_keys", []byte("k"), 0o600); err == nil {
		t.Fatal("write through a symlinked ~/.ssh must be refused")
	}
	if _, err := os.Stat(filepath.Join(dir, "etc/sudoers.d/authorized_keys")); err == nil {
		t.Fatal("file was created through the symlink")
	}
	for _, f := range []func() error{
		func() error { return l.Chown("/home/eve/.ssh/authorized_keys", 0, 0) },
		func() error { return l.Chmod("/home/eve/.ssh/authorized_keys", 0o600) },
		func() error { return l.MkdirAll("/home/eve/.ssh/x", 0o700) },
		func() error { return l.Remove("/home/eve/.ssh/authorized_keys") },
	} {
		if f() == nil {
			t.Fatal("op through a symlinked ~/.ssh must be refused")
		}
	}
	os.MkdirAll(filepath.Join(dir, "home/bob/.ssh"), 0o700)
	if err := l.WriteFile("/home/bob/.ssh/authorized_keys", []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// every op crosses the privsep socket with allowlist enforcement on the root side
func TestRemoteAllOps(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()
	a, b := net.Pipe()
	go Serve(a, NewFake())
	r := NewRemote(b)
	if err := r.MkdirAll("/etc/ssh/sshd_config.d", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteFile("/etc/ssh/sshd_config.d/a.conf", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Chmod("/etc/ssh/sshd_config.d/a.conf", 0o640); err != nil {
		t.Fatal(err)
	}
	if err := r.Chown("/etc/ssh/sshd_config.d/a.conf", 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.Remove("/etc/ssh/sshd_config.d/a.conf"); err != nil {
		t.Fatal(err)
	}
	if r.Remove("/bin/sh") == nil || r.Chown("/bin/sh", 0, 0) == nil || r.MkdirAll("/usr/x", 0o755) == nil {
		t.Fatal("denied ops must fail through the socket too")
	}
	if _, err := r.Run(context.Background(), "bash", "-c", "id"); err == nil {
		t.Fatal("bash must be denied client side")
	}
	var re *RunError
	err := &RunError{Cmd: "x", Err: os.ErrPermission}
	if !errors.As(error(err), &re) || !errors.Is(err, os.ErrPermission) {
		t.Fatal("RunError must unwrap")
	}
}

func TestCannotRun(t *testing.T) {
	_, err := Local{}.Run(context.Background(), "apachectl", "configtest")
	if _, lerr := exec.LookPath("apachectl"); lerr == nil {
		t.Skip("apachectl installed")
	}
	if !CannotRun(err) {
		t.Fatalf("local: %v", err)
	}
	if !CannotRun(&RunError{Err: errors.New(exec.ErrNotFound.Error())}) {
		t.Fatal("remote text form not detected")
	}
	nginx := &RunError{Cmd: "nginx -t", Err: errors.New("exit status 1"),
		Stderr: `nginx: [emerg] open() "/run/nginx.pid" failed (13: Permission denied)`}
	if !CannotRun(nginx) {
		t.Fatal("nginx non-root not detected")
	}
	if CannotRun(nil) || CannotRun(&RunError{Err: errors.New("exit status 1")}) {
		t.Fatal("false positive")
	}
}

func TestRemoteGlob(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()
	os.MkdirAll(filepath.Join(dir, "home/u/.valet/Nginx/sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "home/u/.valet/Nginx/b.test"), nil, 0o644)
	os.WriteFile(filepath.Join(dir, "home/u/.valet/Nginx/a.test"), nil, 0o644)

	a, b := net.Pipe()
	go Serve(a, Local{})
	r := NewRemote(b)

	got := strings.Join(r.Glob("/home/u/.valet/Nginx/*"), ",")
	if got != "/home/u/.valet/Nginx/a.test,/home/u/.valet/Nginx/b.test" {
		t.Fatalf("glob: %s", got)
	}
	if g := r.Glob("/home/u/.valet/Nginx"); len(g) != 2 {
		t.Fatalf("dir include: %v", g)
	}
	if g := r.Glob("/nope/*"); len(g) != 0 {
		t.Fatalf("missing: %v", g)
	}
}

// a link planted at a temp file name must not redirect root's write, and the temp file must not stay behind
func TestWriteFileIgnoresPlantedTemp(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()
	ssh := filepath.Join(dir, "home/eve/.ssh")
	victim := filepath.Join(dir, "victim")
	if err := errors.Join(os.MkdirAll(ssh, 0o700), os.WriteFile(victim, []byte("root"), 0o600),
		os.Symlink(victim, filepath.Join(ssh, "authorized_keys.krgn-tmp")),
		os.WriteFile(filepath.Join(ssh, "authorized_keys"), []byte("old"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := (Local{}).WriteFile("/home/eve/.ssh/authorized_keys", []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "root" {
		t.Fatalf("victim overwritten: %q", b)
	}
	st, err := os.Lstat(filepath.Join(ssh, "authorized_keys"))
	if b, _ := os.ReadFile(filepath.Join(ssh, "authorized_keys")); err != nil || string(b) != "new" ||
		st.Mode() != 0o640 {
		t.Fatal(string(b), st, err)
	}
	if ents, _ := os.ReadDir(ssh); len(ents) != 2 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

// the path check and the operation are separate steps: a directory swapped for a link in between must not help
func TestHomeOpsCannotLeaveHome(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()
	if err := errors.Join(os.MkdirAll(filepath.Join(dir, "home/eve"), 0o755), os.MkdirAll(filepath.Join(dir, "etc"), 0o755),
		os.Symlink("../../etc", filepath.Join(dir, "home/eve/.ssh"))); err != nil {
		t.Fatal(err)
	}
	if d, err := parentDir("/home/eve/.ssh/authorized_keys"); err == nil {
		d.Close()
		t.Fatal("opened a directory outside the home")
	}
	if err := mkdirAll("/home/eve/.ssh/x", 0o755); err == nil {
		t.Fatal("created a directory outside the home")
	}
}

func TestReadFileRegularOnly(t *testing.T) {
	dir := t.TempDir()
	old := hostfs.Root
	hostfs.Root = dir
	defer func() { hostfs.Root = old }()
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	big, err := os.Create(filepath.Join(dir, "big"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(big.Truncate(maxRead+1), big.Close()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/fifo", "/", "/big"} {
		done := make(chan error, 1)
		go func() { _, err := Local{}.ReadFile(p); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("%s was read", p)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reading %s blocks", p)
		}
	}
}

func TestPkgAllowlist(t *testing.T) {
	pkg := func(a ...string) []string { return append(slices.Clone(PkgArgs), a...) }
	for _, a := range [][]string{pkg("apt-get", "install", "-y", "auditd"), pkg("dnf", "-y", "upgrade", "--security")} {
		if err := Allowed("systemd-run", a); err != nil {
			t.Fatalf("%v denied: %v", a, err)
		}
	}
	for _, a := range [][]string{pkg(), pkg("apt-get"), pkg("sh", "-c", "id"), pkg("apt-get", "purge", "x"),
		pkg("--uid=0", "apt-get", "install"), {PkgArgs[0], "apt-get", "install"}} {
		if err := Allowed("systemd-run", a); err == nil {
			t.Fatalf("%v allowed", a)
		}
	}
}
