package sqlstore

import (
	"strings"
	"testing"
)

func TestTransportRisk(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGHOST", "")
	for _, tc := range []struct {
		dsn  string
		risk bool
	}{
		{"sqlite:///var/lib/zeroauthy.db", false},
		{"postgres://u:pw@db.internal:5432/za", true},
		{"postgres://u:pw@db.internal/za?sslmode=disable", true},
		{"postgres://u:pw@db.internal/za?sslmode=allow", true},
		{"postgres://u:pw@db.internal/za?sslmode=prefer", true},
		{"postgres://u:pw@db.internal/za?sslmode=require", false},
		{"postgres://u:pw@db.internal/za?sslmode=verify-ca", false},
		{"postgresql://u:pw@db.internal/za?sslmode=verify-full", false},
		{"postgres://u:pw@localhost/za", false},
		{"postgres://u:pw@127.0.0.1:5432/za?sslmode=disable", false},
		{"postgres://u:pw@[::1]/za", false},
		{"postgres://u:pw@/za?host=/var/run/postgresql", false},
		{"postgres://u:pw@db.internal/za?host=/var/run/postgresql", false},
		{"postgres://u:pw@/za", false},
		{"postgres://u:pw@/za?host=db.internal", true},
		{"mysql://u:pw@db.internal:3306/za", true},
		{"mysql://u:pw@db.internal/za?tls=false", true},
		{"mysql://u:pw@db.internal/za?tls=preferred", true},
		{"mysql://u:pw@db.internal/za?tls=true", false},
		{"mysql://u:pw@db.internal/za?tls=skip-verify", false},
		{"mysql://u:pw@db.internal/za?tls=custom-ca", false},
		{"mysql://u:pw@127.0.0.1/za", false},
		{"mysql://u:pw@localhost:3306/za", false},
	} {
		risk := TransportRisk(tc.dsn)
		if (risk != "") != tc.risk {
			t.Errorf("TransportRisk(%q) = %q, want risk %v", tc.dsn, risk, tc.risk)
		}
		if strings.Contains(risk, "pw") || strings.Contains(risk, "db.internal") {
			t.Errorf("risk message quotes the DSN: %q", risk)
		}
	}
}
