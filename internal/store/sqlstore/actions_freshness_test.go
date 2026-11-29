package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// Force an old consistent snapshot before the writer lock. Public WithTx
// currently selects READ COMMITTED, but repository correctness must also hold
// for MySQL caller transactions retaining their REPEATABLE READ snapshot.
func TestActionsCallerSnapshot(t *testing.T) {
	for name, mk := range dialectsUnderTest(t) {
		if name != "mysql" {
			continue
		}
		for _, scenario := range []string{"deploy", "delete-bound", "force-delete-bound"} {
			t.Run(name+"/"+scenario, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				s := mk(t)
				a := s.Actions()
				tid := "snapshot-" + scenario
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				must(s.Tenants().Create(ctx, &store.Tenant{ID: tid, Name: tid}))
				must(a.PutBuild(ctx, &store.Build{TenantID: tid, ID: "b", Status: store.BuildBuilt}))
				must(a.PutArtifact(ctx, tid, "b", []byte("artifact")))
				must(a.CreateAction(ctx, &store.Action{TenantID: tid, ID: "a", Name: "a", Trigger: "post-login", Runtime: "node22", DraftBuildID: "b"}))
				_, err := a.Deploy(ctx, tid, "a", "")
				must(err)
				err = s.atomic(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}, func(tx *Store) error {
					// A nonlocking read establishes a repeatable-read snapshot.
					var count int
					if err := tx.queryRow(ctx, "SELECT COUNT(*) FROM action_versions WHERE tenant_id=?", tid).Scan(&count); err != nil {
						return err
					}
					if scenario == "deploy" {
						if _, err := a.Deploy(ctx, tid, "a", ""); err != nil {
							return err
						}
						v, err := tx.Actions().Deploy(ctx, tid, "a", "")
						if err != nil {
							return err
						}
						if v.Number != 3 {
							return errors.New("stale version number")
						}
						return nil
					}
					if _, err := a.ReplaceBindings(ctx, tid, "post-login", []store.Binding{{ActionID: "a"}}); err != nil {
						return err
					}
					if scenario == "force-delete-bound" {
						return tx.Actions().DeleteAction(ctx, tid, "a", true)
					}
					err := tx.Actions().DeleteAction(ctx, tid, "a", false)
					if !errors.Is(err, store.ErrConflict) {
						return errors.New("stale binding read permitted deletion")
					}
					return nil
				})
				must(err)
			})
		}
	}
}
