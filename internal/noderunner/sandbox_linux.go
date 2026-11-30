//go:build linux

package noderunner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type sandboxSpec struct {
	ReadOnlyProbe string
	Node          string
	Reads         []string
	Temp          string
	MemoryMB      int
	Probe         string
}

// sandboxCommand re-execs this binary; init dispatch also works in Go test
// binaries. No helper executable or server environment is given to the child.
func sandboxCommand(spec sandboxSpec, args []string) (*exec.Cmd, error) {
	node, err := exec.LookPath(spec.Node)
	if err != nil {
		return nil, err
	}
	spec.Node, err = filepath.EvalSymlinks(node)
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(self, append([]string{"__runner-sandbox", base64.RawURLEncoding.EncodeToString(body)}, args...)...)
	cmd.Env = []string{}
	setProcAttr(cmd)
	return cmd, nil
}

func sandboxSelfTest(node, dir string, memory int) error {
	temp, err := os.MkdirTemp(dir, "probe-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	cmd, err := sandboxCommand(sandboxSpec{Node: node, Reads: []string{dir}, Temp: temp, MemoryMB: memory, Probe: "/etc/hostname"}, nil)
	if err != nil {
		return err
	}
	if out, err := runSandboxProbe(cmd); err != nil {
		return fmt.Errorf("Linux runner sandbox self-test failed: %w (%s)", err, out)
	}
	// Also prove that this Node installation can boot with the exact policy.
	cmd, err = sandboxCommand(sandboxSpec{Node: node, Reads: []string{dir}, Temp: temp, MemoryMB: memory}, []string{"-e", "0"})
	if err != nil {
		return err
	}
	if out, err := runSandboxProbe(cmd); err != nil {
		return fmt.Errorf("Linux runner sandbox Node self-test failed: %w (%s)", err, out)
	}
	return nil
}

func confineRunner(cmd *exec.Cmd, reads []string, temp string, memory int) error {
	helper, err := sandboxCommand(sandboxSpec{Node: cmd.Path, Reads: reads, Temp: temp, MemoryMB: memory}, cmd.Args[1:])
	if err != nil {
		return err
	}
	cmd.Path, cmd.Args, cmd.Env, cmd.SysProcAttr = helper.Path, helper.Args, helper.Env, helper.SysProcAttr
	return nil
}

func probeSandbox(cfg Config, dir string) error {
	report, err := sandboxDecision(cfg.Unsandboxed, func() error { return sandboxSelfTest(cfg.Node, dir, cfg.MaxMemoryMB) })
	report.Runner = cfg.Name
	recordSandbox(report)
	return err
}

func runSandboxProbe(cmd *exec.Cmd) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bounded := exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)
	bounded.Env = cmd.Env
	bounded.SysProcAttr = cmd.SysProcAttr
	return bounded.CombinedOutput()
}
