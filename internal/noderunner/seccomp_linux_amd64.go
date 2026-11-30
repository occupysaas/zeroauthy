//go:build linux && amd64

package noderunner

import "golang.org/x/sys/unix"

const unixArchitecture = "amd64"

func archSyscalls() []uint32 {
	return []uint32{unix.SYS_ARCH_PRCTL, unix.SYS_STAT, unix.SYS_LSTAT, unix.SYS_ACCESS, unix.SYS_READLINK, unix.SYS_POLL, unix.SYS_SELECT, unix.SYS_EPOLL_WAIT, unix.SYS_EPOLL_CREATE, unix.SYS_PIPE, unix.SYS_DUP2, unix.SYS_GETRLIMIT, unix.SYS_RENAME, unix.SYS_MKDIR, unix.SYS_RMDIR, unix.SYS_UNLINK}
}

func openFlagOffsets() map[uint32]uint32 {
	return map[uint32]uint32{unix.SYS_OPEN: 24, unix.SYS_OPENAT: 32}
}
