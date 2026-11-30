//go:build !linux

package noderunner

import "os/exec"

func probeSandbox(cfg Config, dir string) error {
	recordSandbox(SandboxReport{Runner: cfg.Name, Mode: "unsandboxed (platform)", Network: "javascript (unix sockets only; TCP unrestricted)"})
	return nil
}
func confineRunner(cmd *exec.Cmd, reads []string, temp string, memory int) error { return nil }
