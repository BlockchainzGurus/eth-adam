package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"unsafe"
)

// ZAP parses the answers of a hostile application with the UID of this service. Before the JVM starts, a re-exec of
// this binary restricts itself with Landlock: ZAP cannot open the signing key, the mTLS keys or the snapshots, writes
// only below its home and opens TCP connections only to the local relay. Seccomp (seccomp.go) denies the other sockets.

const (
	confinedCommand = "confined-exec"
	unconfined      = "none"
	// minLandlockABI is the first version with TCP rules (Linux 6.7).
	minLandlockABI = 4

	sysLandlockCreateRuleset = 444 // same numbers on every architecture
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	rulesetVersionFlag = 1
	rulePathBeneath    = 1
	ruleNetPort        = 2
	netBindTCP         = 1 << 0
	netConnectTCP      = 1 << 1
	scopeAll           = 1<<0 | 1<<1 // abstract UNIX sockets and signals
	prSetNoNewPrivs    = 38
	openPath           = 0x200000 // O_PATH

	fsReadExec = 1<<0 | 1<<2 | 1<<3                 // execute, read file, read directory
	fsFileOnly = 1<<0 | 1<<1 | 1<<2 | 1<<14 | 1<<15 // the rights that apply to a file

	// zapMainPort is where ZAP opens its local proxy, on loopback, even with -cmd.
	zapMainPort = 8080
)

// readablePaths is all that ZAP needs to read. /etc/eth-adam (keys) and /work (snapshots) are deliberately absent.
var readablePaths = []string{
	"/opt/java", "/zap", "/lib", "/lib64", "/usr/lib", "/usr/share/zoneinfo",
	"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/etc/ssl", "/etc/localtime",
	"/proc/cpuinfo", "/proc/meminfo", "/proc/stat", "/proc/sys", "/proc/filesystems",
	"/sys/fs/cgroup", "/sys/devices/system/cpu", "/dev/random", "/dev/urandom",
}

// landlockABI returns the version offered by the kernel, 0 when Landlock is absent or disabled.
func landlockABI() int {
	abi, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, rulesetVersionFlag)
	if errno != 0 {
		return 0
	}
	return int(abi) // #nosec G115 -- small version number
}

type ruleset struct{ fd, fs uintptr }

func newRuleset(abi int) (ruleset, error) {
	r := ruleset{fs: 1<<15 - 1}
	if abi >= 5 {
		r.fs = 1<<16 - 1 // adds ioctl on devices
	}
	attr := make([]byte, 24)
	binary.LittleEndian.PutUint64(attr, uint64(r.fs))
	binary.LittleEndian.PutUint64(attr[8:], netBindTCP|netConnectTCP)
	size := uintptr(16)
	if abi >= 6 {
		binary.LittleEndian.PutUint64(attr[16:], scopeAll)
		size = 24
	}
	// #nosec G103 -- landlock_create_ruleset(2) takes a pointer to this structure
	fd, _, errno := syscall.Syscall(sysLandlockCreateRuleset, uintptr(unsafe.Pointer(&attr[0])), size, 0)
	if errno != 0 {
		return r, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	r.fd = fd
	return r, nil
}

func (r ruleset) add(kind uintptr, rule []byte) error {
	// #nosec G103 -- landlock_add_rule(2) takes a pointer to this structure
	if _, _, errno := syscall.Syscall6(sysLandlockAddRule, r.fd, kind, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_add_rule: %w", errno)
	}
	return nil
}

// allowPath grants access below path. A path missing from the image grants nothing.
func (r ruleset) allowPath(path string, access uintptr) error {
	info, err := os.Stat(path) // #nosec G304 G703 -- constants above and the home created by zap.go
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		access &= fsFileOnly
	}
	fd, err := syscall.Open(path, openPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = syscall.Close(fd) }()
	rule := make([]byte, 12)
	binary.LittleEndian.PutUint64(rule, uint64(access&r.fs))
	binary.LittleEndian.PutUint32(rule[8:], uint32(fd)) // #nosec G115 -- a file descriptor
	return r.add(rulePathBeneath, rule)
}

func (r ruleset) allowPort(access uint64, port uint16) error {
	rule := make([]byte, 16)
	binary.LittleEndian.PutUint64(rule, access)
	binary.LittleEndian.PutUint64(rule[8:], uint64(port))
	return r.add(ruleNetPort, rule)
}

// confine restricts the calling thread, which must then call execve. It fails closed.
func confine(home string, relayPort uint16) error {
	abi := landlockABI()
	if abi < minLandlockABI {
		return fmt.Errorf("landlock ABI %d", abi)
	}
	r, err := newRuleset(abi)
	if err != nil {
		return err
	}
	readable := append(slices.Clone(readablePaths), "/proc/"+strconv.Itoa(os.Getpid())) // execve keeps the PID
	for _, path := range readable {
		if err := r.allowPath(path, fsReadExec); err != nil {
			return err
		}
	}
	for _, path := range []string{home, "/dev/null"} {
		if err := r.allowPath(path, r.fs); err != nil {
			return err
		}
	}
	err = errors.Join(
		r.allowPort(netConnectTCP, relayPort),
		r.allowPort(netBindTCP, zapMainPort),
		r.allowPort(netBindTCP, 0), // the loopback callback service uses an ephemeral port
	)
	if err != nil {
		return err
	}
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("no_new_privs: %w", errno)
	}
	if _, _, errno := syscall.RawSyscall(sysLandlockRestrictSelf, r.fd, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return restrictSockets()
}

// runConfined implements "confined-exec <home> <relay port> <program> [args]". It returns only on failure.
func runConfined(args []string) error {
	if len(args) < 3 {
		return errors.New("missing arguments")
	}
	port, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil {
		return err
	}
	runtime.LockOSThread() // Landlock and seccomp apply to the thread: execve must happen on the same one
	if err := confine(args[0], uint16(port)); err != nil {
		return err
	}
	return syscall.Exec(args[2], args[2:], os.Environ()) // #nosec G204 G702 -- constants of zap.go
}
