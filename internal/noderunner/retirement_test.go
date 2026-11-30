package noderunner

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"
)

type retirementState struct{ spent atomic.Bool }

func TestRetirementDrainsInFlight(t *testing.T) {
	p, err := New(Config{Spent: func(state any) bool { return state.(*retirementState).spent.Load() }, Script: []byte(`import readline from 'node:readline';readline.createInterface({input:process.stdin}).on('line',line=>{let r=JSON.parse(line);setTimeout(()=>process.stdout.write(JSON.stringify({id:r.id,pid:process.pid})+'\n'),r.delay||0)}).on('close',()=>process.exit(0));`), OnStart: func(string) any { return &retirementState{} }}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	entered := make(chan struct{})
	done := make(chan json.RawMessage, 1)
	errc := make(chan error, 1)
	go func() {
		raw, err := p.CallWith(context.Background(), "t", map[string]any{"delay": 150}, CallOptions{Prepare: func(any) { close(entered) }})
		done <- raw
		errc <- err
	}()
	<-entered
	old, err := p.CallWith(context.Background(), "t", map[string]any{}, CallOptions{Prepare: func(state any) { state.(*retirementState).spent.Store(true) }})
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := p.Call(context.Background(), "t", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	var oldPID, newPID struct{ PID int }
	json.Unmarshal(old, &oldPID)
	json.Unmarshal(fresh, &newPID)
	if oldPID.PID == newPID.PID {
		t.Fatal("spent process accepted a new call")
	}
	select {
	case raw := <-done:
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
		var first struct{ PID int }
		json.Unmarshal(raw, &first)
		if first.PID != oldPID.PID {
			t.Fatal("in-flight call moved processes")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight call did not finish")
	}
}
