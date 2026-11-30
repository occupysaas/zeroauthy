//go:build linux && (amd64 || arm64)

package noderunner

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// bootstrapFD is deliberately outside the child's RLIMIT_NOFILE. It is open
// only before the initial execveat and CLOEXEC closes it atomically at exec.
// Afterwards open, dup, fcntl and SCM_RIGHTS cannot recreate that descriptor.
const bootstrapFD = 256

func applySeccomp() error {
	const load = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	const jump = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	const allow = unix.SECCOMP_RET_ALLOW
	const refuse = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	arch := uint32(unix.AUDIT_ARCH_X86_64)
	if unixArchitecture == "arm64" {
		arch = unix.AUDIT_ARCH_AARCH64
	}
	filter := []unix.SockFilter{
		{Code: load, K: 4}, {Code: jump, K: arch, Jt: 1}, {Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: load, K: 0},
	}
	ret := func(k uint32) { filter = append(filter, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k}) }
	// Each special block is skipped entirely unless its syscall number matches.
	special := func(n uint32, body []unix.SockFilter) {
		filter = append(filter, unix.SockFilter{Code: jump, K: n, Jf: uint8(len(body))})
		filter = append(filter, body...)
	}
	special(unix.SYS_EXECVEAT, []unix.SockFilter{
		{Code: load, K: 16}, {Code: jump, K: bootstrapFD, Jf: 3},
		{Code: load, K: 48}, {Code: jump, K: unix.AT_EMPTY_PATH, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: allow}, {Code: unix.BPF_RET | unix.BPF_K, K: refuse},
	})
	special(unix.SYS_SOCKET, []unix.SockFilter{
		{Code: load, K: 16}, {Code: jump, K: unix.AF_INET, Jt: 1}, {Code: jump, K: unix.AF_INET6, Jf: 5},
		{Code: load, K: 24}, {Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf},
		{Code: jump, K: unix.SOCK_STREAM, Jt: 1}, {Code: jump, K: unix.SOCK_DGRAM, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: allow}, {Code: unix.BPF_RET | unix.BPF_K, K: refuse},
	})
	// Permit only terminal/pipe queries and nonblocking mode, never arbitrary
	// filesystem/device ioctls on the read-only runtime files.
	ioctls := []unix.SockFilter{{Code: load, K: 24}}
	for _, request := range []uint32{unix.TCGETS, unix.TIOCGWINSZ, unix.TIOCINQ, 0x5421 /* FIONBIO, Linux amd64/arm64 UAPI */} {
		ioctls = append(ioctls, unix.SockFilter{Code: jump, K: request, Jf: 1}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: allow})
	}
	ioctls = append(ioctls, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: refuse})
	special(unix.SYS_IOCTL, ioctls)
	// Node/libuv and the Go probe may create threads, never processes/namespaces.
	const required = unix.CLONE_VM | unix.CLONE_SIGHAND | unix.CLONE_THREAD
	const flags = required | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SYSVSEM | unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID | unix.CLONE_CHILD_CLEARTID | unix.CLONE_CHILD_SETTID
	special(unix.SYS_CLONE, []unix.SockFilter{
		{Code: load, K: 16}, {Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: required}, {Code: jump, K: required, Jf: 5},
		{Code: load, K: 16}, {Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: ^uint32(flags)}, {Code: jump, K: 0, Jf: 2},
		{Code: unix.BPF_RET | unix.BPF_K, K: allow}, {Code: unix.BPF_RET | unix.BPF_K, K: refuse}, {Code: unix.BPF_RET | unix.BPF_K, K: refuse},
	})
	// On Landlock ABI 1/2, opening O_RDONLY|O_TRUNC would bypass WRITE_FILE.
	for nr, offset := range openFlagOffsets() {
		special(nr, []unix.SockFilter{
			{Code: load, K: offset}, {Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: unix.O_TRUNC}, {Code: jump, K: 0, Jt: 4},
			{Code: load, K: offset}, {Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: unix.O_ACCMODE}, {Code: jump, K: 0, Jf: 1},
			{Code: unix.BPF_RET | unix.BPF_K, K: refuse}, {Code: unix.BPF_RET | unix.BPF_K, K: allow},
		})
	}
	special(unix.SYS_CLONE3, []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)}})
	// Signals are limited to this process (includes V8's fatal-error path).
	for _, nr := range []uint32{unix.SYS_KILL, unix.SYS_TGKILL} {
		special(nr, []unix.SockFilter{{Code: load, K: 16}, {Code: jump, K: uint32(os.Getpid()), Jf: 1}, {Code: unix.BPF_RET | unix.BPF_K, K: allow}, {Code: unix.BPF_RET | unix.BPF_K, K: refuse}})
	}
	// All special bodies return. The accumulator is still the syscall number
	// when they are skipped. Unlisted calls (including execve, ptrace, mount,
	// bpf, keyctl, namespaces, io_uring and module calls) return EPERM.
	calls := []uint32{
		unix.SYS_READ, unix.SYS_WRITE, unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_PREAD64, unix.SYS_PWRITE64,
		unix.SYS_CLOSE, unix.SYS_CLOSE_RANGE, unix.SYS_NEWFSTATAT, unix.SYS_FSTAT, unix.SYS_STATX,
		unix.SYS_LSEEK, unix.SYS_READLINKAT, unix.SYS_GETDENTS64, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2,
		unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MADVISE, unix.SYS_MREMAP, unix.SYS_BRK, unix.SYS_MEMBARRIER,
		unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
		unix.SYS_FUTEX, unix.SYS_SET_TID_ADDRESS, unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
		unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY, unix.SYS_SCHED_GETPARAM, unix.SYS_SCHED_GETSCHEDULER, unix.SYS_GETCPU,
		unix.SYS_CLOCK_GETTIME, unix.SYS_CLOCK_GETRES, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_NANOSLEEP, unix.SYS_GETTIMEOFDAY,
		unix.SYS_GETPID, unix.SYS_GETPPID, unix.SYS_GETTID, unix.SYS_GETUID, unix.SYS_GETEUID, unix.SYS_GETGID, unix.SYS_GETEGID,
		unix.SYS_UNAME, unix.SYS_GETRANDOM, unix.SYS_GETRUSAGE, unix.SYS_SYSINFO,
		unix.SYS_FCNTL, unix.SYS_DUP, unix.SYS_DUP3,
		unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_PWAIT2, unix.SYS_EVENTFD2, unix.SYS_PIPE2,
		unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN, unix.SYS_ACCEPT4, unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME,
		unix.SYS_GETSOCKOPT, unix.SYS_SETSOCKOPT, unix.SYS_SHUTDOWN, unix.SYS_SENDTO, unix.SYS_RECVFROM, unix.SYS_SENDMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMSG, unix.SYS_RECVMMSG,
		unix.SYS_FSYNC, unix.SYS_FDATASYNC, unix.SYS_FTRUNCATE, unix.SYS_MKDIRAT, unix.SYS_UNLINKAT, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2, unix.SYS_SYMLINKAT, unix.SYS_LINKAT,
		unix.SYS_GETCWD, unix.SYS_CHDIR, unix.SYS_UMASK, unix.SYS_EXIT, unix.SYS_EXIT_GROUP,
	}
	calls = append(calls, archSyscalls()...)
	for _, nr := range calls {
		filter = append(filter, unix.SockFilter{Code: jump, K: nr, Jf: 1})
		ret(allow)
	}
	ret(refuse)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	_, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return errno
	}
	return nil
}
