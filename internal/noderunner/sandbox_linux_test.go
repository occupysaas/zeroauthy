//go:build linux

package noderunner

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSandboxSelfTest(t *testing.T) {
	dir := t.TempDir()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	if err := sandboxSelfTest(node, dir, 256); err != nil {
		t.Fatal(err)
	}
}

// These probes bypass JS and Node permissions: denial must come from Linux.
func TestSandboxProbes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "tenant-secret")
	if err := os.WriteFile(other, []byte("throwaway"), 0600); err != nil {
		t.Fatal(err)
	}
	reads := t.TempDir()
	readOnly := filepath.Join(reads, "read-only")
	if err := os.WriteFile(readOnly, []byte("throwaway"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := sandboxSpec{ReadOnlyProbe: readOnly, Node: node, Reads: []string{reads}, Temp: t.TempDir(), MemoryMB: 256, Probe: other}
	cmd, err := sandboxCommand(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kernel probes: %v: %s", err, out)
	}
}

func TestSandboxSelfTestRefusesUnlessExplicit(t *testing.T) {
	unavailable := func() error { return os.ErrPermission }
	report, err := sandboxDecision(false, unavailable)
	if err == nil || report.Mode != "refused" || report.SelfTest {
		t.Fatalf("silent degradation: %+v %v", report, err)
	}
	report, err = sandboxDecision(true, unavailable)
	if err != nil || report.Mode != "unsandboxed (explicit opt-out)" || report.SelfTest {
		t.Fatalf("opt-out: %+v %v", report, err)
	}
}

func TestSandboxStartupStatus(t *testing.T) {
	p, err := New(Config{Name: "startup-probe", Script: []byte("process.stdin.resume()")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, report := range SandboxStatus() {
		if report.Runner == "startup-probe" && report.Mode == "linux" && report.SelfTest {
			return
		}
	}
	t.Fatal("startup self-test not exposed")
}

// Launch without Node's permission flags to prove Linux, rather than the JS
// guard or Node, enforces the filesystem boundary and the descriptor ceiling.
func TestSandboxNativeNodeProbes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	reads, temp := t.TempDir(), t.TempDir()
	fixture := filepath.Join(reads, "read-only")
	if err := os.WriteFile(fixture, []byte("throwaway-read-only"), 0600); err != nil {
		t.Fatal(err)
	}
	spec := sandboxSpec{Node: node, Reads: []string{reads}, Temp: temp, MemoryMB: 256}
	code := `const fs=require('fs'); const assert=require('assert');
 for(const file of ['/etc/passwd','/proc/1/environ']) assert.throws(()=>fs.readFileSync(file),{code:'EACCES'});
 const fixture=process.argv[1],temp=process.argv[2];
 assert.equal(fs.readFileSync(fixture,'utf8'),'throwaway-read-only');
 assert.throws(()=>fs.chmodSync(fixture,0o644),{code:'EPERM'});
 assert.throws(()=>fs.openSync(fixture,fs.constants.O_RDONLY|fs.constants.O_TRUNC));
 fs.writeFileSync(temp+'/allowed','throwaway');
 assert.equal(fs.readFileSync(temp+'/allowed','utf8'),'throwaway');
 const fds=[];try {for(;;) {const fd=fs.openSync(fixture,'r');assert(fd<256);fds.push(fd);}} catch(e){assert.equal(e.code,'EMFILE');}
 for(const fd of fds) fs.closeSync(fd);
 `
	cmd, err := sandboxCommand(spec, []string{"-e", code, fixture, temp})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("native Node probes: %v: %s", err, out)
	}
}
