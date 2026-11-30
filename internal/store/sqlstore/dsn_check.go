package sqlstore

import (
	"net"
	"net/url"
	"os"
	"strings"
)

// TransportRisk reports why a PostgreSQL or MySQL DSN may send credentials
// and data in clear text (Plan 45a §7.2), or "" when it does not: TLS is
// required, or every host is loopback or a unix socket. The message never
// quotes the DSN, which may carry a password.
//
// PostgreSQL: sslmode absent (the driver's default is prefer, and
// PGSSLMODE applies), disable, allow or prefer is a risk; prefer and allow
// fall back to clear text when the server or an attacker refuses TLS.
// MySQL: tls absent, false or preferred is a risk.
func TransportRisk(dsn string) string {
	scheme, _, _ := strings.Cut(dsn, "://")
	u, err := url.Parse(dsn)
	if err != nil {
		return ""
	}
	q := u.Query()
	switch scheme {
	case "postgres", "postgresql":
		mode := q.Get("sslmode")
		if mode == "" {
			mode = os.Getenv("PGSSLMODE")
		}
		switch mode {
		case "require", "verify-ca", "verify-full":
			return ""
		}
		hosts := q.Get("host")
		if hosts == "" {
			hosts = u.Host
		}
		if hosts == "" {
			hosts = os.Getenv("PGHOST")
		}
		if allLocal(hosts) {
			return ""
		}
		return "the PostgreSQL connection does not require TLS (sslmode is missing or disable, allow or prefer); set sslmode=verify-full (or require)"
	case "mysql":
		switch q.Get("tls") {
		case "", "false", "preferred":
			if allLocal(u.Host) {
				return ""
			}
			return "the MySQL connection does not require TLS (tls is missing, false or preferred); set tls=true (or a registered TLS config)"
		}
	}
	return ""
}

// allLocal reports whether every comma-separated host (with or without a
// port) is loopback or a unix socket path; an empty list is the driver's
// local default.
func allLocal(hosts string) bool {
	for _, h := range strings.Split(hosts, ",") {
		h = strings.TrimSpace(h)
		if h == "" || strings.HasPrefix(h, "/") {
			continue
		}
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		h = strings.Trim(h, "[]")
		if strings.EqualFold(h, "localhost") {
			continue
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			continue
		}
		return false
	}
	return true
}
