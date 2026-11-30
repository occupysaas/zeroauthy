//go:build linux

package noderunner

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Dispatch before the application's main (or a test main) can load secrets.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "__runner-sandbox" {
		return
	}
	if err := runSandboxHelper(); err != nil {
		fmt.Fprintln(os.Stderr, "runner sandbox:", err)
		os.Exit(126)
	}
	os.Exit(0)
}

func runSandboxHelper() error {
	if len(os.Args) < 3 {
		return fmt.Errorf("missing sandbox configuration")
	}
	body, err := base64.RawURLEncoding.DecodeString(os.Args[2])
	if err != nil {
		return err
	}
	var spec sandboxSpec
	if err := json.Unmarshal(body, &spec); err != nil {
		return err
	}
	if spec.Node == "" || spec.Temp == "" || spec.MemoryMB < 32 {
		return fmt.Errorf("invalid sandbox configuration")
	}
	runtime.LockOSThread() // Landlock and seccomp must apply to the thread that execs.
	fd, err := unix.Open(spec.Node, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Dup3(fd, bootstrapFD, unix.O_CLOEXEC); err != nil {
		return err
	}
	unix.Close(fd)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if err := applyLandlock(spec); err != nil {
		return err
	}
	// V8's pointer sandbox reserves a 1 TiB PROT_NONE cage, even for tiny heaps.
	// The virtual-address limit includes that reservation and a bounded margin.
	as := uint64(2<<40) + uint64(spec.MemoryMB+1024)<<20
	for resource, value := range map[int]uint64{unix.RLIMIT_AS: as, unix.RLIMIT_DATA: uint64(spec.MemoryMB+1024) << 20, unix.RLIMIT_NOFILE: 256, unix.RLIMIT_NPROC: 4096, unix.RLIMIT_CORE: 0} {
		var inherited unix.Rlimit
		if err := unix.Getrlimit(resource, &inherited); err != nil {
			return err
		}
		value = min(value, inherited.Cur, inherited.Max) // never loosen an operator's limits
		if err := unix.Setrlimit(resource, &unix.Rlimit{Cur: value, Max: value}); err != nil {
			return err
		}
	}
	// Linux counts threads against NPROC too: a limit of 1 cannot run Node.
	// seccomp's clone flags check is the process-creation boundary instead.
	if err := applySeccomp(); err != nil {
		return err
	}
	if spec.Probe != "" {
		return nativeSandboxProbes(spec)
	}
	argv := append([]string{spec.Node}, os.Args[3:]...)
	ptrs, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		return err
	}
	empty := []byte{0}
	env := []*byte{nil}
	_, _, errno := unix.RawSyscall6(unix.SYS_EXECVEAT, bootstrapFD, uintptr(unsafe.Pointer(&empty[0])), uintptr(unsafe.Pointer(&ptrs[0])), uintptr(unsafe.Pointer(&env[0])), unix.AT_EMPTY_PATH, 0)
	runtime.KeepAlive(ptrs)
	runtime.KeepAlive(argv)
	runtime.KeepAlive(empty)
	runtime.KeepAlive(env)
	return fmt.Errorf("exec Node: %w", errno)
}

func nativeSandboxProbes(spec sandboxSpec) error {
	// Reserve virtual memory only; never fault in pages. Heap + native memory
	// must be bounded independently of V8's huge PROT_NONE address reservation.
	if memory, err := unix.Mmap(-1, 0, (spec.MemoryMB+1025)<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON); err == nil {
		unix.Munmap(memory)
		return fmt.Errorf("writable memory limit probe unexpectedly succeeded")
	}
	if spec.ReadOnlyProbe != "" {
		fd, err := unix.Open(spec.ReadOnlyProbe, unix.O_RDONLY, 0)
		if err != nil {
			return err
		}
		timeErr := unix.UtimesNanoAt(unix.AT_FDCWD, spec.ReadOnlyProbe, nil, 0)
		if timeErr != unix.EPERM {
			unix.Close(fd)
			return fmt.Errorf("read-only file timestamps probe: %v", timeErr)
		}
		err = unix.Fchmod(fd, 0644)
		_, ioctlErr := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
		unix.Close(fd)
		if ioctlErr != unix.EPERM {
			return fmt.Errorf("filesystem ioctl probe was not denied: %v", ioctlErr)
		}
		if err != unix.EPERM {
			return fmt.Errorf("read-only file metadata probe: %v", err)
		}
	}
	for _, path := range []string{"/etc/passwd", "/etc/hostname", "/proc/1/environ", spec.Probe} {
		if _, err := os.ReadFile(path); err == nil {
			return fmt.Errorf("probe unexpectedly read host file")
		}
	}
	for _, domain := range []int{unix.AF_INET, unix.AF_PACKET, unix.AF_NETLINK, unix.AF_UNIX} {
		fd, err := unix.Socket(domain, unix.SOCK_RAW, 0)
		if err == nil {
			unix.Close(fd)
		}
		if err != unix.EPERM {
			return fmt.Errorf("raw socket probe was not denied by seccomp: %v", err)
		}
	}
	// Allowed: glibc's DNS client sends its A and AAAA queries with
	// sendmmsg. With zero messages the call sends nothing; seccomp
	// refusing it (EPERM) would make every hostname lookup fail.
	if fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); err != nil {
		return fmt.Errorf("udp socket probe: %v", err)
	} else {
		_, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), 0, 0, 0, 0, 0)
		unix.Close(fd)
		if errno == unix.EPERM {
			return fmt.Errorf("sendmmsg (DNS queries) denied by seccomp")
		}
	}
	if err := unix.Exec(spec.Node, []string{spec.Node, "-e", "process.exit(99)"}, nil); err != unix.EPERM {
		return fmt.Errorf("execve probe: %v", err)
	}
	return nil
}
