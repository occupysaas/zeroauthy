package runnerprelude_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/actions"
	"github.com/zeroauthy/zeroauthy/internal/config"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/noderunner"
)

// Exactly the same tenant code exercises both public runner protocols.
const probe = `
 const out = {env: JSON.stringify(process.env), crypto: typeof require('crypto').createHash, fetch: typeof fetch};
 for (const name of ['child_process','worker_threads','inspector']) {
   try { require(name); out[name] = 'allowed'; } catch { out[name] = 'denied'; }
 }
 try { require('net').connect('/var/run/zeroauthy-probe.sock'); out.socket = 'allowed'; } catch { out.socket = 'denied'; }
 console.log({password: 'throwaway-probe-password', visible: 'captured'});
`

func TestSharedPreludeProbes(t *testing.T) {
	t.Setenv("ZEROAUTHY_PROBE", "must-not-reach-node")
	for _, kind := range []string{"actions", "customdb"} {
		t.Run(kind, func(t *testing.T) {
			var result json.RawMessage
			var logs []string
			if kind == "actions" {
				p, err := noderunner.New(noderunner.Config{Script: actions.RunnerJS}, slog.New(slog.DiscardHandler))
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				raw, err := p.Call(context.Background(), "t", map[string]any{"version_key": "probe", "handler": "onExecutePostLogin", "code": "exports.onExecutePostLogin=()=>{" + probe + ";console.log(JSON.stringify(out));};"})
				if err != nil {
					t.Fatal(err)
				}
				var resp struct {
					Logs  []string
					Error any
				}
				if err := json.Unmarshal(raw, &resp); err != nil {
					t.Fatal(err)
				}
				if resp.Error != nil {
					t.Fatalf("%s", raw)
				}
				logs = resp.Logs
				if len(logs) > 1 {
					result = json.RawMessage(logs[1])
				}
			} else {
				r, err := customdb.NewNodeRunner(config.CustomDB{}, slog.New(slog.DiscardHandler))
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				result, err = r.Execute(context.Background(), customdb.Request{TenantID: "t", ConnectionID: "c", Script: "login", Source: "function login(e,p,cb){" + probe + ";cb(null,out);}", Args: []any{"email", "throwaway"}, OnLogs: func(v []string) { logs = v }})
				if err != nil {
					t.Fatal(err)
				}
			}
			var out map[string]string
			if err := json.Unmarshal(result, &out); err != nil {
				t.Fatalf("%s: %v", result, err)
			}
			for k, want := range map[string]string{"env": "{}", "crypto": "function", "fetch": "function", "child_process": "denied", "worker_threads": "denied", "inspector": "denied", "socket": "denied"} {
				if out[k] != want {
					t.Errorf("%s=%q want %q", k, out[k], want)
				}
			}
			if len(logs) == 0 || !strings.Contains(logs[0], "captured") || strings.Contains(logs[0], "throwaway-probe-password") {
				t.Fatalf("unsafe/missing capture: %q", logs)
			}
		})
	}
}
