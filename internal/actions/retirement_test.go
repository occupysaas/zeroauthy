package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/config"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/noderunner"
)

func TestRetireOnMaskBudget(t *testing.T) {
	pool, err := NewRunner(config.Actions{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	call := func(ctx context.Context, secret string) (string, []string) {
		t.Helper()
		var state *procState
		raw, err := pool.CallWith(context.Background(), "retire", map[string]any{"version_key": "v", "handler": "onExecutePostLogin", "event": map[string]any{"secret": secret}, "code": `exports.onExecutePostLogin=e=>console.log(process.pid,e.secret);`}, noderunner.CallOptions{Prepare: func(v any) { state = v.(*procState); state.add(ctx) }})
		if err != nil {
			t.Fatal(err)
		}
		var response struct {
			Logs  []string
			Error any
		}
		if err := json.Unmarshal(raw, &response); err != nil {
			t.Fatal(err)
		}
		if response.Error != nil || len(response.Logs) != 1 {
			t.Fatalf("%s", raw)
		}
		pid := strings.Fields(response.Logs[0])[0]
		return pid, state.capture(ctx, customdb.NewRedactor(nil), response.Logs)
	}
	old, _ := call(logscrub.WithCredentials(context.Background(), "first-throwaway"), "first-throwaway")
	values := make([]string, 257)
	for i := range values {
		values[i] = fmt.Sprintf("throwaway-secret-%d", i)
	}
	call(logscrub.WithCredentials(context.Background(), values...), values[0])
	fresh, logs := call(logscrub.WithCredentials(context.Background(), "third-throwaway"), "third-throwaway")
	if fresh == old {
		t.Fatal("spent mask table reused by next Action")
	}
	if len(logs) != 1 || strings.Contains(logs[0], "third-throwaway") {
		t.Fatalf("fresh masking missing: %q", logs)
	}
}

func TestRetireOnLogWindow(t *testing.T) {
	pool, err := NewRunner(config.Actions{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	req := map[string]any{"version_key": "v", "handler": "onExecutePostLogin", "event": map[string]any{}, "code": `exports.onExecutePostLogin=()=>console.log(process.pid);`}
	var state *procState
	first, err := pool.CallWith(context.Background(), "window", req, noderunner.CallOptions{Prepare: func(v any) { state = v.(*procState); state.add(context.Background()) }})
	if err != nil {
		t.Fatal(err)
	}
	state.mu.Lock()
	state.until = time.Now().Add(-time.Second)
	state.mu.Unlock()
	next, err := pool.Call(context.Background(), "window", req)
	if err != nil {
		t.Fatal(err)
	}
	var a, b struct{ Logs []string }
	json.Unmarshal(first, &a)
	json.Unmarshal(next, &b)
	if len(a.Logs) != 1 || len(b.Logs) != 1 || a.Logs[0] == b.Logs[0] {
		t.Fatalf("expired process reused: %s %s", first, next)
	}
}

func TestRetirementPreservesIsolatedCapture(t *testing.T) {
	pool, err := NewRunner(config.Actions{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var state *procState
	raw, err := pool.CallWith(context.Background(), "isolated", map[string]any{"version_key": "v", "handler": "onExecutePostLogin", "event": map[string]any{}, "code": `exports.onExecutePostLogin=()=>console.log('captured');`}, noderunner.CallOptions{Isolated: true, Prepare: func(v any) { state = v.(*procState); state.add(context.Background()) }})
	if err != nil {
		t.Fatal(err)
	}
	var response struct{ Logs []string }
	json.Unmarshal(raw, &response)
	got := state.capture(context.Background(), customdb.NewRedactor(nil), response.Logs)
	if len(got) != 1 || got[0] != "captured" {
		t.Fatalf("isolated capture lost at process exit: %q", got)
	}
}
