package authz

import (
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/testutil/replicaspy"
)

func TestAuthorizeOptsIn(t *testing.T) {
	e := newEnv(t)
	s := replicaspy.New(e.h.Store)
	e.h.Store = s
	q := goodQuery()
	q.Set("audience", "https://api.acme.test")
	q.Set("connection", "Username-Password-Authentication")
	location(t, e.get(t, q))
	for _, m := range []string{"Clients.Get", "Connections.GetByName", "ResourceServers.GetByIdentifier"} {
		s.Check(t, m, true)
	}
}
