// Package runnerprelude embeds the shared tenant-runner hardening and diagnostics.
package runnerprelude

import _ "embed"

// Source is installed beside each runner before tenant code is loaded.
//
//go:embed prelude.mjs
var Source []byte
