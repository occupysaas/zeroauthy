package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/buildinfo"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

type pingFails struct{ store.Store }

func (pingFails) Ping(context.Context) error { return errors.New("down") }

// TestReadyz: readiness reports the release and the schema state, so an
// unattended rolling upgrade can confirm each instance.
func TestReadyz(t *testing.T) {
	old := buildinfo.Version
	buildinfo.Version = "1.2.3"
	t.Cleanup(func() { buildinfo.Version = old })
	schema := func(st store.SchemaStatus, err error) func(*Deps) {
		return func(d *Deps) {
			d.Schema = func(context.Context) (store.SchemaStatus, error) { return st, err }
		}
	}
	for name, tc := range map[string]struct {
		adjust func(*Deps)
		code   int
		body   string
	}{
		"sql store":        {schema(store.SchemaStatus{Version: 66, Latest: 66, FloorKnown: true}, nil), 200, `{"status":"ok","version":"1.2.3","schema":{"version":66,"latest":66,"floor":0}}`},
		"newer compatible": {schema(store.SchemaStatus{Version: 67, Latest: 66, FloorKnown: true}, nil), 200, `{"status":"ok","version":"1.2.3","schema":{"version":67,"latest":66,"floor":0}}`},
		"no schema":        {func(*Deps) {}, 200, `{"status":"ok","version":"1.2.3"}`},
		"schema error":     {schema(store.SchemaStatus{}, errors.New("boom")), 503, `{"status":"unavailable"}`},
		"ping fails":       {func(d *Deps) { d.Store = pingFails{d.Store} }, 503, `{"status":"unavailable"}`},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newMgmtEnvWith(t, tc.adjust)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "https://"+mgmtSystemHost+"/readyz", nil))
			if rec.Code != tc.code || strings.TrimSpace(rec.Body.String()) != tc.body {
				t.Fatalf("readyz = %d %s, want %d %s", rec.Code, rec.Body, tc.code, tc.body)
			}
		})
	}
}
