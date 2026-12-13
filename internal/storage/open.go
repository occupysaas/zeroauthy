// Package storage opens a store.Store driver from a DSN.
package storage

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/memory"
	"github.com/zeroauthy/zeroauthy/internal/store/sqlstore"
	"github.com/zeroauthy/zeroauthy/pkg/storeplugin"
)

// Open returns the driver named by the DSN scheme: memory://, sqlite://,
// postgres:// (or postgresql://), mysql://, and
// plugin:///absolute/path/to/binary?arg=...&arg=..., which starts an external
// gRPC storage plugin; each arg value becomes one argv entry, in order, and
// no other query key is accepted.
func Open(ctx context.Context, dsn string) (store.Store, error) {
	return OpenWith(ctx, dsn, sqlstore.Options{})
}

// OpenWith is Open with SQL pool and read-replica options. A replica DSN
// with a driver other than PostgreSQL or MySQL is an error.
func OpenWith(ctx context.Context, dsn string, o sqlstore.Options) (store.Store, error) {
	// Errors never quote the DSN: it may carry a password. A *url.Error
	// embeds the whole URL, so it is not wrapped either.
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, errors.New("storage: DSN is not a valid URL; check the host, the port and the percent-encoding of the user name and password")
	}
	if u.Scheme == "" {
		return nil, errors.New("storage: DSN has no scheme (e.g. memory://, sqlite:///path.db)")
	}
	switch u.Scheme {
	case "sqlite", "postgres", "postgresql", "mysql":
		return sqlstore.OpenWith(ctx, dsn, o)
	}
	if o.ReplicaDSN != "" {
		return nil, errors.New("storage: storage.replica_dsn needs a PostgreSQL or MySQL storage.dsn")
	}
	switch u.Scheme {
	case "memory":
		return memory.New(), nil
	case "plugin":
		// Arguments may carry secrets: errors name a bad key, never a value.
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") {
			return nil, errors.New("storage: plugin DSN must be plugin:///absolute/path/to/binary")
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return nil, errors.New("storage: plugin DSN: the query string is malformed")
		}
		for k := range q {
			if k != "arg" {
				return nil, fmt.Errorf("storage: plugin DSN: unknown query parameter %q (only arg is allowed)", k)
			}
		}
		return storeplugin.Open(ctx, u.Path, q["arg"]...)
	default:
		return nil, fmt.Errorf("storage: driver %q is not available in this build", u.Scheme)
	}
}

// Migrator is implemented by drivers with a schema (the SQL drivers).
type Migrator interface {
	Migrate(ctx context.Context) error
	CheckSchema(ctx context.Context) error
}
