package config

import "testing"

func TestRunnerSandboxOptOut(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_RUNNER__UNSANDBOXED=1"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Runner.Unsandboxed {
		t.Fatal("explicit runner opt-out not loaded")
	}
	cfg, err = Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Runner.Unsandboxed {
		t.Fatal("sandbox must default to required")
	}
}
