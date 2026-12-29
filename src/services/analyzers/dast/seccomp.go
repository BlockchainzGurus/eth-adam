package main

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// Landlock filters bind(2) and connect(2) of plain TCP only: MPTCP, SCTP and UDP would let a compromised ZAP reach the
// services of verifier-net. This seccomp filter closes them: ZAP opens only plain TCP sockets, which Landlock then
// restricts to the relay, and UNIX sockets.

const (
	protocolMPTCP = 262
	msgFastOpen   = 0x20000000 // connects from sendto(2): not every kernel checks it against Landlock

	sysIOUringSetup = 425 // same number on every architecture
	x32SyscallBit   = 0x40000000

	prSetSeccomp      = 22
	seccompModeFilter = 2
	seccompKill       = 0x80000000 // the whole process
	seccompErrno      = 0x00050000
	seccompAllow      = 0x7fff0000

	// offsets in struct seccomp_data; the arguments are 64 bit little-endian and the kernel reads these ones as int
	seccompNr   = 0
	seccompArch = 4
	seccompArgs = 16

	bpfLoad = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
	bpfAnd  = syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K
	bpfJeq  = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
	bpfJge  = syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K
	bpfJset = syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K
	bpfRet  = syscall.BPF_RET | syscall.BPF_K
)

// socketFilter builds the filter for this architecture. In a jump, the two numbers are the instructions to skip when the
// comparison is true and when it is false.
func socketFilter() ([]syscall.SockFilter, error) {
	var auditArch, sendmmsg uint32
	switch runtime.GOARCH {
	case "amd64":
		auditArch, sendmmsg = 0xc000003e, 307
	case "arm64":
		auditArch, sendmmsg = 0xc00000b7, 269
	default:
		return nil, fmt.Errorf("no seccomp filter for %s", runtime.GOARCH)
	}
	arg := func(n uint32) uint32 { return seccompArgs + 8*n }
	deny := func(errno syscall.Errno) uint32 { return seccompErrno | uint32(errno) } // #nosec G115 -- small constants

	filter := []syscall.SockFilter{
		// The numbers below are valid only for the native ABI.
		{Code: bpfLoad, K: seccompArch},
		{Code: bpfJeq, Jt: 1, Jf: 0, K: auditArch},
		{Code: bpfRet, K: seccompKill},
		{Code: bpfLoad, K: seccompNr},
		{Code: bpfJge, Jt: 0, Jf: 1, K: x32SyscallBit},
		{Code: bpfRet, K: seccompKill},
		// io_uring opens sockets without calling socket(2).
		{Code: bpfJeq, Jt: 0, Jf: 1, K: sysIOUringSetup},
		{Code: bpfRet, K: deny(syscall.ENOSYS)},
	}
	for _, send := range []struct{ nr, flags uint32 }{
		{syscall.SYS_SENDTO, 3}, {syscall.SYS_SENDMSG, 2}, {sendmmsg, 3},
	} {
		filter = append(filter,
			syscall.SockFilter{Code: bpfJeq, Jt: 0, Jf: 4, K: send.nr},
			syscall.SockFilter{Code: bpfLoad, K: arg(send.flags)},
			syscall.SockFilter{Code: bpfJset, Jt: 0, Jf: 1, K: msgFastOpen},
			syscall.SockFilter{Code: bpfRet, K: deny(syscall.EOPNOTSUPP)},
			syscall.SockFilter{Code: bpfRet, K: seccompAllow},
		)
	}
	return append(filter,
		syscall.SockFilter{Code: bpfJeq, Jt: 1, Jf: 0, K: syscall.SYS_SOCKET},
		syscall.SockFilter{Code: bpfRet, K: seccompAllow},
		syscall.SockFilter{Code: bpfLoad, K: arg(0)},
		syscall.SockFilter{Code: bpfJeq, Jt: 8, Jf: 0, K: syscall.AF_UNIX},
		syscall.SockFilter{Code: bpfJeq, Jt: 1, Jf: 0, K: syscall.AF_INET},
		syscall.SockFilter{Code: bpfJeq, Jt: 0, Jf: 5, K: syscall.AF_INET6},
		syscall.SockFilter{Code: bpfLoad, K: arg(1)},
		syscall.SockFilter{Code: bpfAnd, K: 0xf}, // without SOCK_CLOEXEC and SOCK_NONBLOCK
		syscall.SockFilter{Code: bpfJeq, Jt: 0, Jf: 2, K: syscall.SOCK_STREAM},
		syscall.SockFilter{Code: bpfLoad, K: arg(2)},
		syscall.SockFilter{Code: bpfJeq, Jt: 1, Jf: 2, K: 0},
		// The JVM takes this error for a missing protocol and goes on; any other one is an exception.
		syscall.SockFilter{Code: bpfRet, K: deny(syscall.EPROTONOSUPPORT)},
		syscall.SockFilter{Code: bpfRet, K: seccompAllow},
		syscall.SockFilter{Code: bpfJeq, Jt: 0, Jf: 1, K: syscall.IPPROTO_TCP},
		syscall.SockFilter{Code: bpfRet, K: seccompAllow},
		syscall.SockFilter{Code: bpfRet, K: deny(syscall.EPROTONOSUPPORT)},
	), nil
}

// restrictSockets applies the filter to the calling thread, which needs no_new_privs. execve keeps it.
func restrictSockets() error {
	filter, err := socketFilter()
	if err != nil {
		return err
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} // #nosec G115 -- a few dozen instructions
	// #nosec G103 -- prctl(2) takes a pointer to this structure
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetSeccomp, seccompModeFilter, uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}
