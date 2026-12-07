package sqlstore

import (
	"context"
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zeroauthy/zeroauthy/internal/store"
)

// replicaReaders lists "receiver.Method" for every non-test method in this
// package whose body mentions readRow or readQuery (called or passed on).
func replicaReaders(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, n, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Body == nil {
				continue
			}
			recv := fn.Recv.List[0].Type
			if st, ok := recv.(*ast.StarExpr); ok {
				recv = st.X
			}
			id, ok := recv.(*ast.Ident)
			if !ok || id.Name == "Store" { // the helpers themselves live on *Store
				continue
			}
			uses := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "readRow" || sel.Sel.Name == "readQuery") {
					uses = true
				}
				return !uses
			})
			if uses {
				out = append(out, id.Name+"."+fn.Name.Name)
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestReplicaAllowListMatchesCode(t *testing.T) {
	got := replicaReaders(t)
	want := slices.Sorted(slices.Values(replicaAllowList))
	for _, m := range got {
		if !slices.Contains(want, m) {
			t.Errorf("%s reads through readRow/readQuery but is not in replicaAllowList", m)
		}
	}
	for _, m := range want {
		if !slices.Contains(got, m) {
			t.Errorf("replicaAllowList names %s, which does not read through readRow/readQuery", m)
		}
	}
}

func TestReplicaDenyListDisjoint(t *testing.T) {
	for _, m := range replicaAllowList {
		recv, method, _ := strings.Cut(m, ".")
		if slices.Contains(replicaDenyList, recv) || slices.Contains(replicaDenyList, m) {
			t.Errorf("%s is on both the allow and the deny list", m)
		}
		if recv == "users" && method != "List" {
			t.Errorf("%s: only users.List (search) may read the replica", m)
		}
	}
	// Every deny-list receiver must exist, so a rename cannot silently
	// drop it from the guard.
	src, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, e := range src {
		if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			b, _ := os.ReadFile(e.Name())
			all.Write(b)
		}
	}
	for _, d := range replicaDenyList {
		recv, _, _ := strings.Cut(d, ".")
		if !strings.Contains(all.String(), "func (r "+recv+")") {
			t.Errorf("deny-list receiver %q not found in the package", recv)
		}
	}
}

// countingQuerier stands in for the replica: it counts statements and runs
// them on the primary.
type countingQuerier struct {
	n  atomic.Int64
	db *sql.DB
}

func (c *countingQuerier) ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error) {
	c.n.Add(1)
	return c.db.ExecContext(ctx, q, args...)
}
func (c *countingQuerier) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	c.n.Add(1)
	return c.db.QueryContext(ctx, q, args...)
}
func (c *countingQuerier) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	c.n.Add(1)
	return c.db.QueryRowContext(ctx, q, args...)
}

// TestReplicaAllowListRoutes calls every allow-listed public method and
// checks it reaches the replica with the opt-in and not without it, on
// every dialect (SQLite with a stand-in replica).
func TestReplicaAllowListRoutes(t *testing.T) {
	calls := map[string]func(ctx context.Context, s *Store){
		"tenants.GetByName":     func(ctx context.Context, s *Store) { _, _ = s.Tenants().GetByName(ctx, "x") },
		"tenants.GetByDomain":   func(ctx context.Context, s *Store) { _, _ = s.Tenants().GetByDomain(ctx, "x.example.test") },
		"clients.Get":           func(ctx context.Context, s *Store) { _, _ = s.Clients().Get(ctx, "t", "c") },
		"connections.GetByName": func(ctx context.Context, s *Store) { _, _ = s.Connections().GetByName(ctx, "t", "n") },
		"connections.List": func(ctx context.Context, s *Store) {
			_, _, _ = s.Connections().List(ctx, "t", store.ConnectionFilter{}, store.Page{})
		},
		"resourceServers.GetByIdentifier": func(ctx context.Context, s *Store) {
			_, _ = s.ResourceServers().GetByIdentifier(ctx, "t", "https://api")
		},
		"hostedLogins.Get":      func(ctx context.Context, s *Store) { _, _ = s.HostedLogins().Get(ctx, "t") },
		"promptRenderings.Get":  func(ctx context.Context, s *Store) { _, _ = s.PromptRenderings().Get(ctx, "t", "login", "login") },
		"signingKeys.List":      func(ctx context.Context, s *Store) { _, _ = s.SigningKeys().List(ctx, "t") },
		"customSigningKeys.Get": func(ctx context.Context, s *Store) { _, _ = s.CustomSigningKeys().Get(ctx, "t") },
		"logs.SearchLogs": func(ctx context.Context, s *Store) {
			_, _, _ = s.Logs().SearchLogs(ctx, "t", nil, store.LogPage{IncludeTotals: true})
		},
		"users.List": func(ctx context.Context, s *Store) {
			_, _, _ = s.Users().List(ctx, "t", nil, store.UserSort{}, store.Page{})
		},
	}
	for _, m := range replicaAllowList {
		if _, ok := calls[m]; !ok && m != "logs.searchLogsByBody" {
			t.Errorf("no routing case for allow-listed %s", m)
		}
	}
	for name, mk := range dialectsUnderTest(t) {
		t.Run(name, func(t *testing.T) {
			s := mk(t)
			cq := &countingQuerier{db: s.db}
			s.rq, s.rs = cq, newReplicaState(0)
			s.setReplicaUsableForTest(true)
			for m, call := range calls {
				cq.n.Store(0)
				call(context.Background(), s)
				if n := cq.n.Load(); n != 0 {
					t.Errorf("%s without opt-in: %d replica statements", m, n)
				}
				call(store.WithReplicaReads(context.Background()), s)
				if cq.n.Load() == 0 {
					t.Errorf("%s with opt-in did not read the replica", m)
				}
			}
		})
	}
}
