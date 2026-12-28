package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain lets the test binary play this service re-executing itself and the confined program.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == confinedCommand {
		fmt.Println(runConfined(os.Args[2:]))
		os.Exit(1)
	}
	if len(os.Args) > 1 && os.Args[1] == "confined-probe" {
		probe(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func probe(home, secret, allowed, denied string) {
	outcome := func(name string, err error) { fmt.Printf("%s=%v\n", name, err == nil) }
	_, err := os.ReadFile(secret)
	outcome("secret", err)
	_, err = os.ReadDir(filepath.Dir(secret))
	outcome("secret-dir", err)
	outcome("write-outside", os.WriteFile(filepath.Join(filepath.Dir(secret), "x"), nil, 0o600))
	outcome("write-home", os.WriteFile(filepath.Join(home, "x"), nil, 0o600))
	for name, addr := range map[string]string{"allowed-port": allowed, "denied-port": denied} {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
		}
		outcome(name, err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:9") // neither the port of ZAP nor an ephemeral one
	if err == nil {
		_ = l.Close()
	}
	outcome("bind", err)
}

func TestConfinement(t *testing.T) {
	if landlockABI() < minLandlockABI {
		t.Skip("Landlock not available on this kernel")
	}
	home, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "dast.key")
	if err := os.WriteFile(secret, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The probe must be readable inside the confinement: it is copied in the home.
	self, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = self.Close() }()
	program := filepath.Join(home, "probe")
	out, err := os.OpenFile(program, os.O_WRONLY|os.O_CREATE, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, self); err != nil {
		t.Fatal(err)
	}
	_ = out.Close()
	var addrs []string
	for range 2 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		addrs = append(addrs, l.Addr().String())
	}
	_, port, _ := net.SplitHostPort(addrs[0])
	raw, err := exec.Command(os.Args[0], confinedCommand, home, port, program, "confined-probe", home, secret, addrs[0], addrs[1]).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	for _, want := range []string{
		"secret=false", "secret-dir=false", "write-outside=false", "write-home=true",
		"allowed-port=true", "denied-port=false", "bind=false",
	} {
		if !strings.Contains("\n"+string(raw), "\n"+want+"\n") {
			t.Errorf("want %s in:\n%s", want, raw)
		}
	}
}

func TestConfinedExecFailsClosed(t *testing.T) {
	if landlockABI() < minLandlockABI {
		t.Skip("Landlock not available on this kernel")
	}
	raw, err := exec.Command(os.Args[0], confinedCommand, "/does/not/exist", "not-a-port", "/bin/true").CombinedOutput()
	if err == nil || !strings.Contains(string(raw), "invalid syntax") {
		t.Fatalf("%v: %s", err, raw)
	}
}
