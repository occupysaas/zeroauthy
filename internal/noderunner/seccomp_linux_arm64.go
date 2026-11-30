//go:build linux && arm64

package noderunner

import "golang.org/x/sys/unix"

const unixArchitecture = "arm64"

func archSyscalls() []uint32 { return nil }

func openFlagOffsets() map[uint32]uint32 { return map[uint32]uint32{unix.SYS_OPENAT: 32} }
