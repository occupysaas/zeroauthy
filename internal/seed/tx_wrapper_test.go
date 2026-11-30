package seed

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/actions/actionstest"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/store/sqlstore"
)

// Seed transactions seal through a wrapper bound to the transaction. With
// the tenant key hierarchy (Plan 45a) an unbound wrapper reads the hierarchy
// through the outer store and, on SQLite's single connection, waits for the
// transaction that holds it: startup hung on seeds with Actions plus event
// streams or a phone provider.
func TestSeedWithActionsOnSQLiteKeyHierarchy(t *testing.T) {
	t.Setenv("STREAM_TOKEN", "stream-token-fixture")
	t.Setenv("PHONE_TOKEN", "phone-token-fixture")
	f, err := Parse([]byte(`tenants:
- name: acme
  actions:
  - name: Receive
    supported_triggers: [{id: event-stream, version: v1}]
    code: exports.onExecuteEventStream = async () => {};
    deploy: true
  event_streams:
  - name: Events
    subscriptions: [{event_type: user.created}]
    destination: {type: webhook, configuration: {webhook_endpoint: 'https://events.example.invalid/intake', webhook_authorization: {method: bearer, token: '${STREAM_TOKEN}'}}}
  phone_provider:
    name: twilio
    configuration: {sid: AC00000000000000000000000000000000, default_from: '+14155550100', delivery_methods: [text]}
    credentials: {auth_token: '${PHONE_TOKEN}'}
`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := sqlstore.Open(ctx, "sqlite://"+filepath.Join(t.TempDir(), "seed.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	w, err := keys.NewTenantWrapper(ctx, st, make([]byte, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	ae := actionstest.NewOffline(t, st, w)
	done := make(chan error, 1)
	go func() { done <- ApplyWithActions(ctx, st, f, fixedNow, w, ae.Engine) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("seed did not finish: a transaction seals through the outer store")
	}
}
