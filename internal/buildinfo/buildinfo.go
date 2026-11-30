// Package buildinfo holds the build's version for packages below main.
package buildinfo

// Version is the release this binary was built as ("v1.2.3", "v1.2.3-rc.1")
// or "dev". The zeroauthy command sets it from its -ldflags version at start.
var Version = "dev"
