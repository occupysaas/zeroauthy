//go:build linux

package noderunner

import (
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// runtimeFiles grants individual dynamic-loader dependencies, not /usr or the
// host filesystem. Node's resolver and TLS additionally need public host config.
func runtimeFiles(node string) ([]string, error) {
	files := []string{node}
	seen := map[string]bool{}
	triplet := "x86_64-linux-gnu"
	if runtime.GOARCH == "arm64" {
		triplet = "aarch64-linux-gnu"
	}
	dirs := []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/lib/" + triplet, "/usr/lib/" + triplet}
	var visit func(string) error
	visit = func(name string) error {
		real, err := filepath.EvalSymlinks(name)
		if err != nil {
			return err
		}
		if seen[real] {
			return nil
		}
		seen[real] = true
		files = append(files, real)
		f, err := elf.Open(real)
		if err != nil {
			return err
		}
		defer f.Close()
		for _, p := range f.Progs {
			if p.Type == elf.PT_INTERP {
				b := make([]byte, p.Filesz)
				if _, err := p.ReadAt(b, 0); err != nil {
					return err
				}
				if err := visit(string(b[:len(b)-1])); err != nil {
					return err
				}
			}
		}
		libs, err := f.ImportedLibraries()
		if err != nil {
			return err
		}
		for _, lib := range libs {
			found := false
			for _, dir := range dirs {
				path := filepath.Join(dir, lib)
				if _, err := os.Stat(path); err == nil {
					if err := visit(path); err != nil {
						return err
					}
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("sandbox: cannot resolve runtime library %s", lib)
			}
		}
		return nil
	}
	if err := visit(node); err != nil {
		return nil, err
	}
	for _, p := range []string{"/etc/ssl/openssl.cnf", "/dev/null", "/dev/urandom", "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/ssl/certs", "/usr/share/zoneinfo"} {
		if _, err := os.Stat(p); err == nil {
			files = append(files, p)
		}
	}
	return files, nil
}

func applyLandlock(spec sandboxSpec) error {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return fmt.Errorf("Landlock ABI: %w", errno)
	}
	if abi < 1 {
		return fmt.Errorf("Landlock ABI 1 required")
	}
	handled := uint64((1 << 13) - 1)
	if abi >= 2 {
		handled |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		handled |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), 8, 0)
	if errno != 0 {
		return fmt.Errorf("Landlock create: %w", errno)
	}
	defer unix.Close(int(fd))
	add := func(path string, rights uint64) error {
		if path == "" {
			return nil
		}
		real, err := filepath.EvalSymlinks(path)
		if os.IsNotExist(err) {
			return nil
		} // absent optional tenant build root grants nothing
		if err != nil {
			return err
		}
		stat, err := os.Stat(real)
		if err != nil {
			return err
		}
		if !stat.IsDir() {
			rights &^= unix.LANDLOCK_ACCESS_FS_READ_DIR
		}
		parent, err := unix.Open(real, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(parent)
		// The kernel ABI is packed (12 bytes), unlike Go's padded struct.
		rule := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(parent)}
		_, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		if e != 0 {
			return fmt.Errorf("Landlock add: %w", e)
		}
		return nil
	}
	files, err := runtimeFiles(spec.Node)
	if err != nil {
		return err
	}
	for _, path := range append(files, spec.Reads...) {
		if err := add(path, unix.LANDLOCK_ACCESS_FS_READ_FILE|unix.LANDLOCK_ACCESS_FS_READ_DIR); err != nil {
			return err
		}
	}
	if err := add(spec.Node, unix.LANDLOCK_ACCESS_FS_EXECUTE|unix.LANDLOCK_ACCESS_FS_READ_FILE); err != nil {
		return err
	}
	// The loader also needs EXECUTE for its interpreter.
	f, err := elf.Open(spec.Node)
	if err != nil {
		return err
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			b := make([]byte, p.Filesz)
			_, err = p.ReadAt(b, 0)
			if err == nil {
				err = add(string(b[:len(b)-1]), unix.LANDLOCK_ACCESS_FS_EXECUTE|unix.LANDLOCK_ACCESS_FS_READ_FILE)
			}
			if err != nil {
				f.Close()
				return err
			}
		}
	}
	f.Close()
	writable := handled &^ (unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_MAKE_CHAR | unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK | unix.LANDLOCK_ACCESS_FS_MAKE_SOCK)
	if err := add(spec.Temp, writable); err != nil {
		return err
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0)
	if errno != 0 {
		return fmt.Errorf("Landlock restrict: %w", errno)
	}
	return nil
}
