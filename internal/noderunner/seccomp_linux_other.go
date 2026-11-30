//go:build linux && !amd64 && !arm64

package noderunner

import "fmt"

const bootstrapFD = 256

func applySeccomp() error { return fmt.Errorf("runner seccomp requires amd64 or arm64") }
