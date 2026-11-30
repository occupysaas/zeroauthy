package server

import (
	"encoding/json"
	"testing"
)

func TestSystemRunnerSandboxStatus(t *testing.T) {
	h, st := newMgmtEnv(t)
	token, _ := operatorToken(t, st, "sandbox-operator@example.test")
	endpoint := "https://" + mgmtSystemHost + "/api/system/runner-sandbox"
	w, _ := sendRaw(h, "GET", endpoint, token, nil)
	var reports []map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reports) != nil {
		t.Fatalf("status=%d %s", w.Code, w.Body)
	}
	for _, tc := range []struct {
		url, token string
		want       int
	}{{endpoint, "", 401}, {"https://acme.example.test/api/system/runner-sandbox", token, 404}} {
		w, _ := sendRaw(h, "GET", tc.url, tc.token, nil)
		if w.Code != tc.want {
			t.Fatalf("status=%d want %d", w.Code, tc.want)
		}
	}
}
