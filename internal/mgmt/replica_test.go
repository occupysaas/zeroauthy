package mgmt_test

import (
	"net/http"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/gen/mgmtapi"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/testutil/replicaspy"
)

func TestMgmtListOptsIn(t *testing.T) {
	e := newUsersEnv(t)
	s := replicaspy.New(e.st)
	e.h.Store = s
	e.list(t, "?q=email%3Aalice%40acme.test")
	s.Check(t, "Users.List", true)
	e.do(t, m2mCaller("read:logs"), "GET", "/api/v2/logs", nil, e.h.ListLogs)
	s.Check(t, "Logs.SearchLogs", true)
	e.do(t, m2mCaller("read:logs"), "GET", "/api/v2/logs?take=1", nil, e.h.ListLogs)
	s.Check(t, "Logs.LatestLogs", false) // checkpoints must not skip rows a replica lacks
	e.do(t, m2mCaller("read:logs"), "GET", "/api/v2/logs?from="+store.FormatLogID(1), nil, e.h.ListLogs)
	s.Check(t, "Logs.LogsAfter", false)
	e.get(t, "auth0|missing", "")
	s.Check(t, "Users.Get", false)
	id := e.clientsEnv.mustCreate(t, map[string]any{"name": "Example"})["client_id"].(string)
	s.Reset()
	e.do(t, m2mCaller("read:clients"), "GET", "/api/v2/clients/"+id, nil, func(w http.ResponseWriter, r *http.Request) { e.h.GetClient(w, r, id, mgmtapi.GetClientParams{}) })
	s.Check(t, "Clients.Get", false)
	rec, _ := e.clientsEnv.patch(t, m2mCaller(allClientScopes...), id, map[string]any{"name": "Updated"})
	if rec.Code != 200 {
		t.Fatalf("PATCH status %d", rec.Code)
	}
	s.Check(t, "tx.Clients.Get", false)
}
