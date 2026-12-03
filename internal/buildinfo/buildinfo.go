// Package buildinfo holds the build's version for packages below main.
package buildinfo

import "runtime/debug"

// Version is the release this binary was built as ("v1.2.3", "v1.2.3-rc.1")
// or "dev". The zeroauthy command sets it from its -ldflags version at start.
var Version = "dev"

// Revision is the Go toolchain's VCS revision. Source archives and development
// test binaries without VCS metadata use the existing build version instead.
func Revision() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				return setting.Value
			}
		}
	}
	return Version
}
