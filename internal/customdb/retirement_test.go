package customdb

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/config"
)

func TestRetireOnMaskBudget(t *testing.T) {
	r := newRunner(t, config.CustomDB{})
	r.maskPolicy = maskPolicy{maxValues: 1}
	req := Request{TenantID: "retire", ConnectionID: "c", Script: "login", Source: `function login(e,p,cb){console.log(p);cb(null,process.pid);}`, Args: []any{"e", "first-throwaway"}}
	var logs []string
	req.OnLogs = func(lines []string) { logs = lines }
	call := func(password string) int {
		t.Helper()
		req.Args[1] = password
		raw, err := r.Execute(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		var pid int
		if err := json.Unmarshal(raw, &pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	old := call("first-throwaway")
	if got := call("second-throwaway"); got != old {
		t.Fatal("exhausting in-flight call must finish")
	}
	fresh := call("third-throwaway")
	if fresh == old {
		t.Fatal("spent mask table reused by next call")
	}
	if len(logs) != 1 || strings.Contains(logs[0], "third-throwaway") {
		t.Fatalf("fresh masking missing: %q", logs)
	}
}

func TestRetireOnLogWindow(t *testing.T) {
	r := newRunner(t, config.CustomDB{})
	req := Request{TenantID: "window", ConnectionID: "c", Script: "login", Source: `function login(e,p,cb){cb(null,process.pid);}`, Args: []any{"e", "throwaway"}}
	first, err := r.Execute(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	p := r.procs["window"]
	r.mu.Unlock()
	p.mu.Lock()
	p.deadline = time.Now().Add(-time.Second)
	p.mu.Unlock()
	next, err := r.Execute(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) == string(next) {
		t.Fatal("expired log window reused by next call")
	}
}
