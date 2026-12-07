// Package replicaspy records the read context seen by memory-backed handler tests.
package replicaspy

import (
	"context"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

type Spy struct {
	store.Store
	seen map[string][]bool
	inTx bool
}

func New(st store.Store) *Spy { return &Spy{Store: st, seen: map[string][]bool{}} }
func (s *Spy) Reset()         { clear(s.seen) }
func (s *Spy) Check(t *testing.T, method string, want bool) {
	t.Helper()
	calls := s.seen[method]
	if len(calls) == 0 {
		t.Errorf("%s was never called", method)
	}
	for _, flag := range calls {
		if flag != want {
			t.Errorf("%s flags %v, want %t", method, calls, want)
			break
		}
	}
	delete(s.seen, method)
}
func (s *Spy) record(ctx context.Context, method string) {
	if s.inTx {
		method = "tx." + method
	}
	s.seen[method] = append(s.seen[method], store.ReplicaReadsAllowed(ctx))
}
func (s *Spy) WithTx(ctx context.Context, fn func(store.Store) error) error {
	return s.Store.WithTx(ctx, func(tx store.Store) error { return fn(&Spy{Store: tx, seen: s.seen, inTx: true}) })
}

type tenantsSpy struct {
	store.Tenants
	spy *Spy
}

func (s *Spy) Tenants() store.Tenants { return tenantsSpy{s.Store.Tenants(), s} }
func (r tenantsSpy) GetByDomain(ctx context.Context, host string) (*store.Tenant, error) {
	r.spy.record(ctx, "Tenants.GetByDomain")
	return r.Tenants.GetByDomain(ctx, host)
}
func (r tenantsSpy) GetByName(ctx context.Context, host string) (*store.Tenant, error) {
	r.spy.record(ctx, "Tenants.GetByName")
	return r.Tenants.GetByName(ctx, host)
}

type clientsSpy struct {
	store.Clients
	spy *Spy
}

func (s *Spy) Clients() store.Clients { return clientsSpy{s.Store.Clients(), s} }
func (r clientsSpy) Get(ctx context.Context, tid, id string) (*store.Client, error) {
	r.spy.record(ctx, "Clients.Get")
	return r.Clients.Get(ctx, tid, id)
}

type connectionsSpy struct {
	store.Connections
	spy *Spy
}

func (s *Spy) Connections() store.Connections { return connectionsSpy{s.Store.Connections(), s} }
func (r connectionsSpy) GetByName(ctx context.Context, tid, name string) (*store.Connection, error) {
	r.spy.record(ctx, "Connections.GetByName")
	return r.Connections.GetByName(ctx, tid, name)
}

type resourceServersSpy struct {
	store.ResourceServers
	spy *Spy
}

func (s *Spy) ResourceServers() store.ResourceServers {
	return resourceServersSpy{s.Store.ResourceServers(), s}
}
func (r resourceServersSpy) GetByIdentifier(ctx context.Context, tid, id string) (*store.ResourceServer, error) {
	r.spy.record(ctx, "ResourceServers.GetByIdentifier")
	return r.ResourceServers.GetByIdentifier(ctx, tid, id)
}

type hostedLoginsSpy struct {
	store.HostedLogins
	spy *Spy
}

func (s *Spy) HostedLogins() store.HostedLogins {
	return hostedLoginsSpy{s.Store.HostedLogins(), s}
}
func (r hostedLoginsSpy) Get(ctx context.Context, tid string) (*store.HostedLoginConfig, error) {
	r.spy.record(ctx, "HostedLogins.Get")
	return r.HostedLogins.Get(ctx, tid)
}

type promptRenderingsSpy struct {
	store.PromptRenderings
	spy *Spy
}

func (s *Spy) PromptRenderings() store.PromptRenderings {
	return promptRenderingsSpy{s.Store.(store.PromptRenderingsProvider).PromptRenderings(), s}
}
func (r promptRenderingsSpy) Get(ctx context.Context, tid, prompt, screen string) (*store.PromptRendering, error) {
	r.spy.record(ctx, "PromptRenderings.Get")
	return r.PromptRenderings.Get(ctx, tid, prompt, screen)
}

type usersSpy struct {
	store.Users
	spy *Spy
}

func (s *Spy) Users() store.Users { return usersSpy{s.Store.Users(), s} }
func (r usersSpy) FindByLogin(ctx context.Context, tid, connection, login string) (*store.User, error) {
	r.spy.record(ctx, "Users.FindByLogin")
	return r.Users.FindByLogin(ctx, tid, connection, login)
}
func (r usersSpy) List(ctx context.Context, tid string, q *store.UserQuery, sort store.UserSort, p store.Page) ([]*store.User, int, error) {
	r.spy.record(ctx, "Users.List")
	return r.Users.List(ctx, tid, q, sort, p)
}
func (r usersSpy) Get(ctx context.Context, tid, id string) (*store.User, error) {
	r.spy.record(ctx, "Users.Get")
	return r.Users.Get(ctx, tid, id)
}

type signingKeysSpy struct {
	store.SigningKeys
	spy *Spy
}

func (s *Spy) SigningKeys() store.SigningKeys { return signingKeysSpy{s.Store.SigningKeys(), s} }
func (r signingKeysSpy) List(ctx context.Context, tid string) ([]*store.SigningKey, error) {
	r.spy.record(ctx, "SigningKeys.List")
	return r.SigningKeys.List(ctx, tid)
}

type logsSpy struct {
	store.Logs
	spy *Spy
}

func (s *Spy) Logs() store.Logs { return logsSpy{s.Store.Logs(), s} }
func (r logsSpy) SearchLogs(ctx context.Context, tid string, q *store.LogQuery, p store.LogPage) ([]store.LogEvent, int, error) {
	r.spy.record(ctx, "Logs.SearchLogs")
	return r.Logs.SearchLogs(ctx, tid, q, p)
}

func (r logsSpy) LogsAfter(ctx context.Context, tid string, after int64, q *store.LogQuery, take int, settled time.Time) ([]store.LogEvent, error) {
	r.spy.record(ctx, "Logs.LogsAfter")
	return r.Logs.LogsAfter(ctx, tid, after, q, take, settled)
}

func (r logsSpy) LatestLogs(ctx context.Context, tid string, q *store.LogQuery, take int, settled time.Time) ([]store.LogEvent, error) {
	r.spy.record(ctx, "Logs.LatestLogs")
	return r.Logs.LatestLogs(ctx, tid, q, take, settled)
}

type customSigningKeysSpy struct {
	store.CustomSigningKeys
	spy *Spy
}

func (s *Spy) CustomSigningKeys() store.CustomSigningKeys {
	return customSigningKeysSpy{s.Store.CustomSigningKeys(), s}
}
func (r customSigningKeysSpy) Get(ctx context.Context, tid string) (*store.CustomSigningKeySet, error) {
	r.spy.record(ctx, "CustomSigningKeys.Get")
	return r.CustomSigningKeys.Get(ctx, tid)
}

func (r connectionsSpy) List(ctx context.Context, tid string, filter store.ConnectionFilter, p store.Page) ([]*store.Connection, int, error) {
	r.spy.record(ctx, "Connections.List")
	return r.Connections.List(ctx, tid, filter, p)
}
