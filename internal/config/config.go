// Package config loads zeroauthy configuration from a YAML file and
// ZEROAUTHY_* environment variables. In variable names, "__" separates
// nesting levels: ZEROAUTHY_SERVER__LISTEN sets server.listen.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/hostname"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-viper/mapstructure/v2"
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"

	"github.com/zeroauthy/zeroauthy/internal/actionsrules"
	"github.com/zeroauthy/zeroauthy/internal/compat"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
)

const envPrefix = "ZEROAUTHY_"

type Config struct {
	// TrustedJA3Header names a header overwritten by the terminating proxy; empty trusts none.
	TrustedJA3Header string `koanf:"trusted_ja3_header"`
	// TrustedJA4Header names a header overwritten by the terminating proxy; empty trusts none.
	TrustedJA4Header string `koanf:"trusted_ja4_header"`
	// Compat is read only from the explicit NONCOMPLIANT environment switches.
	Compat   compat.Switches `koanf:"-"`
	Server   Server          `koanf:"server"`
	Storage  Storage         `koanf:"storage"`
	Security Security        `koanf:"security"`
	Log      Log             `koanf:"log"`
	Email    Email           `koanf:"email"`
	Runner   Runner          `koanf:"runner"`
	CustomDB CustomDB        `koanf:"custom_db"`
	Actions  Actions         `koanf:"actions"`
	Jobs     Jobs            `koanf:"jobs"`
	Logs     Logs            `koanf:"logs"`
	Events   Events          `koanf:"events"`
	// UpdateCheck polls the releases feed for the console's new-version
	// notice.
	UpdateCheck UpdateCheck `koanf:"update_check"`
	// Bootstrap creates the first console operator on an empty install.
	Bootstrap Bootstrap `koanf:"bootstrap"`
	// Hosting configures provider-managed tenant domains.
	Hosting Hosting `koanf:"hosting"`
	// Compatibility holds opt-in switches for Auth0 behaviour that differs
	// from the OAuth 2.0/OpenID Connect specifications. Defaults follow the
	// specifications, so OpenID conformance passes.
	Compatibility Compatibility `koanf:"compatibility"`
	// Seed is an optional path to a declarative seed file applied at startup.
	Seed string `koanf:"seed"`
	// SeedMode is "apply" (the default: the seed overwrites what it
	// defines at every start) or "create_only" (it only creates what is
	// missing, so edits made in the console survive a restart).
	SeedMode string `koanf:"seed_mode"`
	// TestPhone is set from ZA_TEST_MODE and ZA_TEST_PHONE_ENDPOINTS (process
	// settings, never YAML). Zero outside test mode.
	TestPhone TestPhone `koanf:"-"`
}

// UpdateCheck configures the new-version notice. zeroauthy fetches the
// releases feed about twice a day; the request carries only a User-Agent
// naming this version.
type UpdateCheck struct {
	// Enabled turns the check on (the default). Hosting providers that
	// manage upgrades for their customers turn it off.
	Enabled bool `koanf:"enabled"`
	// URL is the releases feed, in GitHub's releases API format; https only.
	URL string `koanf:"url"`
	// AllowPrivateNetworks lets the feed resolve to private and loopback
	// addresses, for a mirror on the local network.
	AllowPrivateNetworks bool `koanf:"allow_private_networks"`
	// FirstDelay shortens the wait before the first poll; set only from
	// ZA_TEST_UPDATE_CHECK_DELAY in test mode.
	FirstDelay time.Duration `koanf:"-"`
}

// Events configures event streams (webhook and Action delivery, and
// server-sent events).
type Events struct {
	// Retention is how long events are kept; at least 24h.
	Retention time.Duration `koanf:"retention"`
	// MaxStreams is the event stream quota per tenant.
	MaxStreams int `koanf:"max_streams"`
	// MaxConnections caps concurrent server-sent event connections per
	// tenant on each server instance.
	MaxConnections int `koanf:"max_connections"`
	// AllowPrivateNetworks permits webhook targets on private, loopback and
	// link-local addresses, which are refused by default.
	AllowPrivateNetworks bool `koanf:"allow_private_networks"`
	// AllowInsecureHTTP permits plain-HTTP webhook targets; for tests and
	// development only.
	AllowInsecureHTTP bool `koanf:"allow_insecure_http"`
}

// Logs configures tenant logs (the Management API logs and log streams),
// not the server's own output (see the log section).
type Logs struct {
	// Retention is how long tenant log events are kept; at least 24h.
	Retention time.Duration `koanf:"retention"`
	// QueueSize is the process-local queue of log events waiting to be
	// written; events past it are dropped.
	QueueSize int `koanf:"queue_size"`
	// Streams is deployment policy for log stream destinations.
	Streams LogStreams `koanf:"streams"`
}

// LogStreams is deployment policy for log stream destinations.
type LogStreams struct {
	// AllowInsecureHTTP permits plain-HTTP log stream targets; for tests and
	// development only.
	AllowInsecureHTTP bool `koanf:"allow_insecure_http"`
	// AllowPrivateNetworks permits log stream and back-channel logout targets
	// on private, loopback and link-local addresses, refused by default.
	AllowPrivateNetworks bool `koanf:"allow_private_networks"`
}

// Server configures the listener, host names, proxies and TLS.
type Server struct {
	// Listen is the address of the HTTP(S) listener, host:port or :port.
	Listen string `koanf:"listen"`
	// BaseDomain makes tenant "acme" reachable at acme.<BaseDomain>.
	BaseDomain string `koanf:"base_domain"`
	// SystemHost is the host of the system tenant, which serves the console
	// at /admin. It defaults to system.<BaseDomain> and is required when
	// BaseDomain is empty. No other tenant may use it.
	SystemHost string `koanf:"system_host"`
	// TrustProxyHeaders honors X-Forwarded-Host. Enable it only behind a
	// proxy that sets the header. Deprecated without TrustedProxyCIDRs.
	TrustProxyHeaders bool `koanf:"trust_proxy_headers"`
	// TrustedProxyCIDRs lists the immediate peers allowed to act as proxies:
	// self-managed custom-domain proxies, and the only peers whose forwarded
	// headers TrustProxyHeaders honors once any are listed. Entries may also
	// be comma-separated (one environment variable).
	TrustedProxyCIDRs []string      `koanf:"trusted_proxy_cidrs"`
	ACME              ACME          `koanf:"acme"`
	CustomDomains     CustomDomains `koanf:"custom_domains"`
	DomainCheck       DomainCheck   `koanf:"domain_check"`
	// TLSCertFile is a PEM certificate chain; with TLSKeyFile the listener
	// serves HTTPS. Read at startup.
	TLSCertFile string `koanf:"tls_cert_file"`
	// TLSKeyFile is the PEM private key of TLSCertFile. Set both or neither.
	TLSKeyFile string `koanf:"tls_key_file"`
	// TLSSelfSigned serves HTTPS with a certificate from a throwaway CA that
	// is generated in memory at every start. It is for test environments
	// (CI, E2E, docker compose), where Auth0 SDKs need an HTTPS issuer, and
	// cannot be combined with tls_cert_file/tls_key_file or ACME. The
	// certificate covers localhost, 127.0.0.1, ::1, the system host, the base
	// domain and *.base_domain, tenant domains, and tls_self_signed_hosts;
	// tenant domains added later get a certificate on first connection.
	TLSSelfSigned bool `koanf:"tls_self_signed"`
	// TLSSelfSignedCAFile receives the throwaway CA certificate (PEM, never
	// its key) at startup so test clients can trust it, for example through
	// NODE_EXTRA_CA_CERTS or SSL_CERT_FILE. Requires tls_self_signed.
	TLSSelfSignedCAFile string `koanf:"tls_self_signed_ca_file"`
	// TLSSelfSignedHosts lists extra DNS names or IP addresses (no port) the
	// self-signed certificate covers, such as a docker compose service name.
	// Entries may also be comma-separated (one environment variable).
	// Requires tls_self_signed.
	TLSSelfSignedHosts []string `koanf:"tls_self_signed_hosts"`
	// HSTS sends Strict-Transport-Security on every response, for
	// deployments behind a TLS-terminating proxy. Without it the header
	// (max-age one year) goes only on HTTPS that zeroauthy terminates.
	HSTS bool `koanf:"hsts"`
	// HSTSIncludeSubdomains adds includeSubDomains to the header: every
	// subdomain of the host must then serve HTTPS for a year.
	HSTSIncludeSubdomains bool `koanf:"hsts_include_subdomains"`
	// HSTSPreload adds preload (for the browsers' preload lists). Requires
	// hsts_include_subdomains.
	HSTSPreload bool `koanf:"hsts_preload"`
	// ReplicaURL is this replica's internal https:// base URL, reachable
	// by the other replicas, which forward AD/LDAP Connector requests to the
	// replica holding a connector's socket (Plan 38a). Leave it empty on a
	// single replica. The listener must serve TLS on it.
	ReplicaURL string `koanf:"replica_url"`
	// ReplicaCAFile is a PEM bundle trusted for the other replicas'
	// replica_url certificates; empty uses the system roots.
	ReplicaCAFile string `koanf:"replica_ca_file"`
}

// SelfSignedHosts returns TLSSelfSignedHosts with comma-separated entries
// split and blanks dropped.
func (s Server) SelfSignedHosts() []string {
	var out []string
	for _, entry := range s.TLSSelfSignedHosts {
		for _, raw := range strings.Split(entry, ",") {
			if raw = strings.TrimSpace(raw); raw != "" {
				out = append(out, raw)
			}
		}
	}
	return out
}

// validateSelfSigned keeps self-signed TLS out of production setups: it
// never coexists with real certificate sources.
func (s Server) validateSelfSigned() []error {
	var errs []error
	if !s.TLSSelfSigned {
		if s.TLSSelfSignedCAFile != "" || len(s.SelfSignedHosts()) > 0 {
			errs = append(errs, errors.New("server.tls_self_signed_ca_file and server.tls_self_signed_hosts need server.tls_self_signed"))
		}
		return errs
	}
	if s.TLSCertFile != "" || s.TLSKeyFile != "" {
		errs = append(errs, errors.New("server.tls_self_signed cannot be combined with server.tls_cert_file/tls_key_file"))
	}
	if s.ACME.Enabled {
		errs = append(errs, errors.New("server.tls_self_signed cannot be combined with server.acme"))
	}
	for _, h := range s.SelfSignedHosts() {
		if net.ParseIP(h) != nil {
			continue
		}
		if _, err := hostname.NormalizeOperatorHost(h); err != nil || strings.Contains(h, ":") {
			errs = append(errs, fmt.Errorf("server.tls_self_signed_hosts: %q is not a DNS name or IP address", h))
		}
	}
	return errs
}

// ACME is opt-in automatic certificate issuance for managed custom domains
// and the hosted wildcard. It never disables certificate validation.
type ACME struct {
	// Enabled turns on ACME certificate issuance.
	Enabled bool `koanf:"enabled"`
	// DirectoryURL is the CA's ACME directory (HTTPS only); accounts are
	// bound to it, so staging and production never share an account.
	DirectoryURL string `koanf:"directory_url"`
	// Email is the ACME account contact address; required when enabled.
	Email string `koanf:"email"`
	// TermsAccepted accepts the CA's terms of service; it must be true when
	// enabled.
	TermsAccepted bool `koanf:"terms_accepted"`
	// DeploymentID is a stable identifier shared by every replica; it binds
	// sealed TLS material to this deployment.
	DeploymentID string `koanf:"deployment_id"`
	// Challenge is http-01 or tls-alpn-01; there is no hidden fallback.
	Challenge string `koanf:"challenge"`
	// HTTPListen serves HTTP-01 challenges (default :80); it must be empty
	// for tls-alpn-01.
	HTTPListen string `koanf:"http_listen"`
	// CABundleFile adds trust roots for the CA's issued chains.
	CABundleFile string `koanf:"ca_bundle_file"`
	// Workers is the number of concurrent certificate workers in this
	// process, 1 to 8.
	Workers        int            `koanf:"workers"`
	HostedWildcard HostedWildcard `koanf:"hosted_wildcard"`
}

// HostedWildcard issues base_domain and *.base_domain through deployment DNS-01.
// Provider credentials stay in deployment files, never tenant state.
type HostedWildcard struct {
	// Enabled requires server.acme.enabled and server.base_domain.
	Enabled bool `koanf:"enabled"`
	// Zone is the DNS zone the provider controls; it must contain base_domain
	// or delegation_zone when CNAME delegation is configured.
	Zone string `koanf:"zone"`
	// Provider selects digitalocean (default), cloudflare, route53 or rfc2136.
	Provider string `koanf:"provider"`
	// TokenFile holds a DigitalOcean or Cloudflare API token; required for those providers.
	TokenFile string `koanf:"token_file"`
	// ZoneID is the Cloudflare or Route 53 hosted-zone ID; required for those providers.
	ZoneID string `koanf:"zone_id"`
	// AccessKeyIDFile holds the Route 53 AWS access-key ID; required for route53.
	AccessKeyIDFile string `koanf:"access_key_id_file"`
	// SecretAccessKeyFile holds the Route 53 AWS secret access key; required for route53.
	SecretAccessKeyFile string `koanf:"secret_access_key_file"`
	// DNSUpdateServer is the RFC 2136 authoritative server IP:port; required for rfc2136.
	DNSUpdateServer string `koanf:"dns_update_server"`
	// DNSUpdateTransport selects udp (default, TCP fallback on truncation) or tcp for rfc2136.
	DNSUpdateTransport string `koanf:"dns_update_transport"`
	// TSIGKeyName is the RFC 2136 HMAC-SHA256 key's DNS name; required for rfc2136.
	TSIGKeyName string `koanf:"tsig_key_name"`
	// TSIGSecretFile holds the base64 RFC 2136 HMAC-SHA256 secret; required for rfc2136.
	TSIGSecretFile string `koanf:"tsig_secret_file"`
	// DelegationZone permits challenge CNAME targets only at or below this
	// deployment-controlled DNS zone, which must be within zone; empty disables delegation.
	DelegationZone string `koanf:"delegation_zone"`
}

// CustomDomains is deployment policy for API custom domains.
type CustomDomains struct {
	// OriginDomain is the operator DNS suffix of private origin aliases
	// (cd-<hex>.<origin_domain>); it defaults to base_domain.
	OriginDomain string `koanf:"origin_domain"`
	// DNSResolver (host:port) answers ownership-proof and diagnostic
	// lookups; it defaults to the host's first resolv.conf nameserver.
	DNSResolver string `koanf:"dns_resolver"`
}

// DomainCheck configures the console's tenant domain status check, an HTTPS
// probe of each domain through the guarded outbound dialer.
type DomainCheck struct {
	// AllowPrivateNetworks lets domains that resolve to private, loopback or
	// link-local addresses pass; for LAN and test deployments.
	AllowPrivateNetworks bool `koanf:"allow_private_networks"`
	// CNAMETarget is the host the console tells customers to point their
	// domain's CNAME at; it defaults to the system host.
	CNAMETarget string `koanf:"cname_target"`
}

// Hosting configures a deployment run by a hosting provider that attaches
// tenant domains itself. Self-hosted installs leave it unset.
type Hosting struct {
	// DomainsToken lets a hosting provider read every tenant domain at
	// GET /api/system/hosting/domains. At least 32 characters; set it from
	// the environment.
	DomainsToken string `koanf:"domains_token"`
	// ManagedDomains says the hosting provider attaches tenant domains to
	// the deployment; the console tells customers so.
	ManagedDomains bool `koanf:"managed_domains"`
}

// OriginDomain is the effective origin suffix, normalized; "" when neither
// it nor base_domain is set.
func (s Server) OriginDomain() string {
	if s.CustomDomains.OriginDomain != "" {
		return tenant.NormalizeHost(s.CustomDomains.OriginDomain)
	}
	return tenant.NormalizeHost(s.BaseDomain)
}

// Bootstrap configures the first console operator for automated installs.
type Bootstrap struct {
	// AdminEmail, when set and the system tenant has no operator, makes
	// the server create that operator at start. It writes the one-time setup
	// link, valid for an hour, to an owner-only file in the temporary
	// directory and logs the file's path as `setup_file`; delete the file
	// after use. It never takes a password.
	AdminEmail string `koanf:"admin_email"`
}

// Storage selects the database.
type Storage struct {
	// DSN selects the driver: memory://, sqlite://, postgres:// (or
	// postgresql://), mysql:// or plugin:///path/to/binary (a gRPC storage
	// plugin).
	DSN string `koanf:"dsn"`
	// AutoMigrate applies pending schema migrations at startup. When false,
	// serve refuses to start against a schema that is behind (run zeroauthy
	// migrate first) or ahead by a breaking migration.
	AutoMigrate bool `koanf:"auto_migrate"`
	// RequireTLS refuses to start when a PostgreSQL or MySQL DSN can reach
	// a host other than loopback or a unix socket without TLS. PostgreSQL
	// needs sslmode require, verify-ca or verify-full; MySQL needs tls=true,
	// skip-verify or a registered config (preferred falls back to clear
	// text). When false such a DSN logs a startup warning.
	RequireTLS bool `koanf:"require_tls"`
	// ReplicaDSN is an optional read replica of the PostgreSQL or MySQL
	// database in dsn (same driver). Lag-tolerant reads on the login path,
	// user search and log search use it; everything else, and every write,
	// uses dsn. The TLS rules and require_tls apply as for dsn. Migrations
	// never touch it. See docs/deployment.md#read-replicas.
	ReplicaDSN string `koanf:"replica_dsn"`
	// ReplicaMaxLag skips the replica while its measured lag exceeds this
	// (1s to 1m: the monitor measures lag in 500ms ticks, so a smaller bound
	// would skip a healthy replica); reads then go to dsn until it catches up.
	ReplicaMaxLag time.Duration `koanf:"replica_max_lag"`
	// MaxOpenConns is the connection pool size for dsn, and separately for
	// replica_dsn (1 to 1000). SQLite always uses one connection.
	MaxOpenConns int `koanf:"max_open_conns"`
}

// BreachedPasswords configures the breached password checker used by
// tenants' breached password detection.
type BreachedPasswords struct {
	// Mode is off, range (the Pwned Passwords range API over HTTPS, sending
	// only a five-character hash prefix) or file (a local sorted corpus).
	Mode string `koanf:"mode"`
	// File is the path of the sorted HASH:COUNT SHA-1 corpus; required in
	// file mode.
	File string `koanf:"file"`
}

// Security holds the master key and server-wide attack protection limits.
type Security struct {
	WebAuthn                    WebAuthn          `koanf:"webauthn"`
	BreachedPasswords           BreachedPasswords `koanf:"breached_passwords"`
	LoginMaxAttemptsExplicit    bool              `koanf:"-"`
	LoginLockoutSecondsExplicit bool              `koanf:"-"`

	// MasterKey is a base64-encoded 32-byte key. Prefer MasterKeyFile.
	MasterKey string `koanf:"master_key"`
	// MasterKeyFile is the path of a file holding the base64 master key.
	// Set only one of MasterKey and MasterKeyFile.
	MasterKeyFile string `koanf:"master_key_file"`
	// PreviousMasterKeysFile lists retired base64 roots, one 32-byte key per line.
	PreviousMasterKeysFile string `koanf:"previous_master_keys_file"`

	// LoginMaxAttempts failed logins for one account within the lockout
	// window lock that account for LoginLockoutSeconds. Per-IP limits are
	// ten times higher.
	LoginMaxAttempts int `koanf:"login_max_attempts"`
	// LoginLockoutSeconds is how long an account stays locked after
	// LoginMaxAttempts failures.
	LoginLockoutSeconds int `koanf:"login_lockout_seconds"`

	// Device activation limits wrong user codes. The transaction limit
	// (misses on one device code) must be at least 1. The IP and tenant
	// limits are off at 0.
	DeviceActivationTxnMaxMisses int `koanf:"device_activation_txn_max_misses"`
	// DeviceActivationIPMaxMisses wrong user codes from one IP lock that IP
	// out of device activation; 0 turns the limit off.
	DeviceActivationIPMaxMisses int `koanf:"device_activation_ip_max_misses"`
	// DeviceActivationIPLockoutSeconds is how long the IP lockout lasts.
	DeviceActivationIPLockoutSeconds int `koanf:"device_activation_ip_lockout_seconds"`
	// DeviceActivationTenantMaxMisses wrong user codes in one tenant within
	// DeviceActivationTenantWindowSeconds pause its device activation; 0
	// turns the limit off.
	DeviceActivationTenantMaxMisses int `koanf:"device_activation_tenant_max_misses"`
	// DeviceActivationTenantWindowSeconds is the window the tenant limit
	// counts misses in.
	DeviceActivationTenantWindowSeconds int `koanf:"device_activation_tenant_window_seconds"`
	// DeviceActivationTenantLockoutSeconds is how long the tenant pause lasts.
	DeviceActivationTenantLockoutSeconds int `koanf:"device_activation_tenant_lockout_seconds"`

	// RateLimit is the general Authentication API request limit.
	RateLimit RateLimit `koanf:"rate_limit"`
}

// WebAuthn controls deployment-wide relying party ID restrictions.
type WebAuthn struct {
	// RestrictSharedRPIDs refuses relying party IDs covering the deployment's
	// own namespaces or another tenant's host. Enable for shared hosting.
	RestrictSharedRPIDs bool `koanf:"restrict_shared_rp_ids"`
}

// RateLimit is security.rate_limit: a token bucket per tenant, client IP
// (an IPv6 /64) and endpoint group, kept in this process. N replicas allow
// N times the rate.
type RateLimit struct {
	// Enabled turns the limit on.
	Enabled bool `koanf:"enabled"`
	// MaxTrackedKeys caps the (tenant, IP) buckets of each group; past it
	// the least recently used bucket is dropped.
	MaxTrackedKeys int `koanf:"max_tracked_keys"`
	// MaxConcurrentSecretVerifications caps legacy (argon2id) client secret
	// checks running at once in this process; 0 means GOMAXPROCS, at least
	// 4. It applies even when the limit is disabled.
	MaxConcurrentSecretVerifications int `koanf:"max_concurrent_secret_verifications"`

	Token     RateLimitGroup `koanf:"token"`     // Token limits /oauth/token.
	Authorize RateLimitGroup `koanf:"authorize"` // Authorize limits /authorize.
	Userinfo  RateLimitGroup `koanf:"userinfo"`  // Userinfo limits /userinfo.
	Discovery RateLimitGroup `koanf:"discovery"` // Discovery limits /.well-known/*.
	Other     RateLimitGroup `koanf:"other"`     // Other limits every other tenant Authentication API route.
}

// RateLimitGroup is one group's bucket: Rate requests per second
// sustained, Burst at once.
type RateLimitGroup struct {
	Rate  float64 `koanf:"rate"`  // Rate is the sustained requests per second.
	Burst int     `koanf:"burst"` // Burst is how many requests may arrive at once.
}

// Groups maps each group's config key to its bucket.
func (r RateLimit) Groups() map[string]RateLimitGroup {
	return map[string]RateLimitGroup{
		"token": r.Token, "authorize": r.Authorize, "userinfo": r.Userinfo, "discovery": r.Discovery, "other": r.Other,
	}
}

func (r RateLimit) validate() []error {
	var errs []error
	if r.MaxConcurrentSecretVerifications < 0 {
		errs = append(errs, errors.New("security.rate_limit.max_concurrent_secret_verifications must not be negative"))
	}
	if !r.Enabled {
		return errs
	}
	if r.MaxTrackedKeys < 1 {
		errs = append(errs, errors.New("security.rate_limit.max_tracked_keys must be positive"))
	}
	for _, name := range []string{"token", "authorize", "userinfo", "discovery", "other"} {
		if g := r.Groups()[name]; g.Rate <= 0 || g.Burst < 1 {
			errs = append(errs, fmt.Errorf("security.rate_limit.%s.rate must be positive and burst at least 1", name))
		}
	}
	return errs
}

// Runner controls the optional Linux kernel sandbox.
// ZEROAUTHY_RUNNER__UNSANDBOXED=1 is an explicit operator opt-out when
// Landlock or seccomp is unavailable; Node permissions still apply.
type Runner struct {
	// Unsandboxed permits Node runners without Linux Landlock/seccomp.
	// Explicit opt-out only; default false refuses unavailable confinement.
	Unsandboxed bool `koanf:"unsandboxed"`
}

// CustomDB configures the runner for custom database connection scripts.
type CustomDB struct {
	Unsandboxed bool          `koanf:"-"`             // copied from Runner by app startup
	Node        string        `koanf:"node"`          // Node.js executable; default "node"
	ModulesDir  string        `koanf:"modules_dir"`   // optional absolute path of allowed npm modules
	MaxMemoryMB int           `koanf:"max_memory_mb"` // runner heap in MB; default 256, at least 32
	IdleTimeout time.Duration `koanf:"idle_timeout"`  // idle runner lifetime; default 5m
}

// Actions configures the Actions runner and the npm dependency builds.
type Actions struct {
	Unsandboxed bool `koanf:"-"` // copied from Runner by app startup
	// JobWorkers is how many durable Actions jobs this server runs at once.
	JobWorkers int `koanf:"job_workers"`
	// JobPollInterval is how often idle job workers look for new jobs.
	JobPollInterval time.Duration `koanf:"job_poll_interval"`
	Node            string        `koanf:"node"` // Node.js executable; default "node"
	// NPMCLI is the absolute path of npm's bin/npm-cli.js; default the npm
	// bundled with Node (<node prefix>/lib/node_modules/npm). Builds run it
	// under Node's permission model, never as a separate npm executable.
	NPMCLI string `koanf:"npm_cli"`
	// Registry is the npm registry (or a mirror for air-gapped installs);
	// default https://registry.npmjs.org/.
	Registry string `koanf:"registry"`
	// CacheDir is the absolute path holding extracted builds, one 0700
	// directory per tenant. Default: <user cache dir>/zeroauthy/actions-cache,
	// i.e. $XDG_CACHE_HOME or $HOME/.cache on Linux. When neither is known
	// the server still starts, logs a warning, and Actions builds fail until
	// cache_dir is set.
	CacheDir            string        `koanf:"cache_dir"`
	MaxMemoryMB         int           `koanf:"max_memory_mb"`         // runner heap; default 256, at least 32
	IdleTimeout         time.Duration `koanf:"idle_timeout"`          // idle runner lifetime; default 5m
	BuildTimeout        time.Duration `koanf:"build_timeout"`         // one build's time limit; default 2m
	MaxArtifactMB       int           `koanf:"max_artifact_mb"`       // installed and packed size cap; default 50, at most 50
	MaxConcurrentBuilds int           `koanf:"max_concurrent_builds"` // builds at once on this server; default 2
}

// maxActionsArtifactMB is the store's artifact limit in MB (10^6 bytes; spec §5).
var maxActionsArtifactMB = actionsrules.Inventory().Limits["artifact_bytes_max"] / 1_000_000

// Jobs configures the workers that run Management API jobs.
type Jobs struct {
	// Workers is how many jobs this process runs at once; default 2. 0
	// disables the pool on this process (another process may run the jobs).
	Workers int `koanf:"workers"`
	// Lease is how long a worker holds a job before another may take it
	// over; workers renew it every third of it. Default 60s, at least 1s.
	Lease time.Duration `koanf:"lease"`
}

// Log configures the server's own log output on stdout.
type Log struct {
	Level  string `koanf:"level"`  // debug, info, warn or error
	Format string `koanf:"format"` // json or text
}

// Email configures outgoing mail (password reset, verification).
type Email struct {
	Driver string `koanf:"driver"` // log (writes mail to the server log; default), dir or smtp
	From   string `koanf:"from"`   // sender address, optionally "Name <address>"; default "zeroauthy@localhost"
	Dir    string `koanf:"dir"`    // directory the dir driver writes messages to; required with it
	SMTP   SMTP   `koanf:"smtp"`
	// LogLinks makes the log driver print reset links in full. Off by
	// default: a logged link lets anyone who reads the log reset a password.
	LogLinks bool `koanf:"log_links"`
	// AllowLocalSMTP permits explicit host:port targets that resolve to private
	// addresses. Leave empty in production unless local relay use is deliberate.
	AllowLocalSMTP []string `koanf:"allow_local_smtp"`
}

// SMTP configures the smtp email driver.
type SMTP struct {
	Host     string `koanf:"host"`     // SMTP server host; required with the smtp driver
	Port     int    `koanf:"port"`     // SMTP server port; default 587
	Username string `koanf:"username"` // optional login name
	Password string `koanf:"password"` // login password; set it in the environment, not the file
	Insecure bool   `koanf:"insecure"` // allow plaintext (no STARTTLS); for local test servers only
}

func defaults() *Config {
	return &Config{
		Server:   Server{Listen: ":8080", ACME: ACME{DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory", Workers: 2}},
		Log:      Log{Level: "info", Format: "json"},
		SeedMode: "apply",
		Security: Security{
			LoginMaxAttempts: 10, LoginLockoutSeconds: 900, BreachedPasswords: BreachedPasswords{Mode: "off"},
			DeviceActivationTxnMaxMisses: 5, DeviceActivationIPMaxMisses: 10, DeviceActivationIPLockoutSeconds: 900,
			DeviceActivationTenantMaxMisses: 1000, DeviceActivationTenantWindowSeconds: 600, DeviceActivationTenantLockoutSeconds: 60,
			RateLimit: defaultRateLimit(),
		},
		Storage:  Storage{ReplicaMaxLag: 2 * time.Second, MaxOpenConns: 20},
		Jobs:     Jobs{Workers: 2, Lease: time.Minute},
		Logs:     Logs{Retention: 30 * 24 * time.Hour, QueueSize: 10000},
		Events:   Events{Retention: 7 * 24 * time.Hour, MaxStreams: 10, MaxConnections: 4},
		CustomDB: CustomDB{Node: "node", MaxMemoryMB: 256, IdleTimeout: 5 * time.Minute},
		Actions: Actions{
			Node: "node", Registry: "https://registry.npmjs.org/", MaxMemoryMB: 256, IdleTimeout: 5 * time.Minute,
			BuildTimeout: 2 * time.Minute, MaxArtifactMB: maxActionsArtifactMB, MaxConcurrentBuilds: 2,
			JobWorkers: 2, JobPollInterval: time.Second,
		},
		Email:       Email{Driver: "log", From: "zeroauthy@localhost", SMTP: SMTP{Port: 587}},
		UpdateCheck: UpdateCheck{Enabled: true, URL: "https://api.github.com/repos/occupysaas/zeroauthy/releases?per_page=20"},
	}
}

// defaultRateLimit is generous: every E2E and conformance lane drives the
// server from one address.
func defaultRateLimit() RateLimit {
	g := RateLimitGroup{Rate: 50, Burst: 200}
	return RateLimit{Enabled: true, MaxTrackedKeys: 50000, Token: g, Authorize: g, Userinfo: g, Discovery: g, Other: g}
}

// Load reads the YAML file at path (skipped when path is ""), applies
// ZEROAUTHY_* variables from environ, and validates the result.
func Load(path string, environ []string) (*Config, error) {
	values := make(map[string]string, len(environ))
	for _, entry := range environ {
		if key, value, ok := strings.Cut(entry, "="); ok {
			values[key] = value
		}
	}
	getenv := func(name string) string { return values[name] }
	if err := compat.ValidateEnv(getenv); err != nil {
		return nil, err
	}
	k := koanf.New(".")
	if path != "" {
		if err := k.Load(file.Provider(path), yaml.Parser()); err != nil {
			return nil, fmt.Errorf("config: read %s: %w", path, err)
		}
	}
	err := k.Load(env.Provider(".", env.Opt{
		Prefix:      envPrefix,
		EnvironFunc: func() []string { return environ },
		TransformFunc: func(key, value string) (string, any) {
			// ZEROAUTHY_CONFIG names the config file (see cmd/zeroauthy); it is
			// not a setting. An empty key makes koanf drop the entry, so it does
			// not reach strict decoding as an unknown key "config".
			if key == envPrefix+"CONFIG" || key == compat.IgnoreClaimsParameterEnv || key == compat.OptionalRedirectURIEnv || key == compat.LogoutTokenTypJWTEnv || key == compat.RedirectURICallbackQueryEnv {
				return "", nil
			}
			key = strings.ToLower(strings.TrimPrefix(key, envPrefix))
			return strings.ReplaceAll(key, "__", "."), value
		},
	}), nil)
	if err != nil {
		return nil, fmt.Errorf("config: environment: %w", err)
	}
	cfg := defaults()
	cfg.Compat = compat.FromEnv(getenv)
	// ErrorUnused makes misspelled keys (file or environment) fail loudly
	// instead of silently leaving a setting at its default.
	err = k.UnmarshalWithConf("", cfg, koanf.UnmarshalConf{
		Tag: "koanf",
		DecoderConfig: &mapstructure.DecoderConfig{
			DecodeHook:       mapstructure.StringToTimeDurationHookFunc(),
			WeaklyTypedInput: true,
			ErrorUnused:      true,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg.Security.LoginMaxAttemptsExplicit = k.Exists("security.login_max_attempts")
	cfg.Security.LoginLockoutSecondsExplicit = k.Exists("security.login_lockout_seconds")
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	tp, err := TestPhoneEndpoints(environ)
	if err != nil {
		return nil, err
	}
	cfg.TestPhone = tp
	if cfg.UpdateCheck.FirstDelay, err = testUpdateCheckDelay(environ); err != nil {
		return nil, err
	}
	return cfg, nil
}

// validateACME checks issuance settings and fills the HTTP-01 listener
// default. Settings of a disabled feature are not interpreted.
func (s *Server) validateACME() []error {
	var errs []error
	a := &s.ACME
	if o := s.CustomDomains.OriginDomain; o != "" {
		if h, err := hostname.NormalizeDNSName(o); err != nil || h != tenant.NormalizeHost(o) {
			errs = append(errs, fmt.Errorf("server.custom_domains.origin_domain %q must be a DNS name without scheme or port", o))
		}
	}
	if r := s.CustomDomains.DNSResolver; r != "" {
		if _, err := netip.ParseAddrPort(r); err != nil {
			errs = append(errs, fmt.Errorf("server.custom_domains.dns_resolver %q must be an IP address and port", r))
		}
	}
	if a.HostedWildcard.Enabled {
		w := a.HostedWildcard
		base, err := hostname.NormalizeDNSName(s.BaseDomain)
		zone, zerr := hostname.NormalizeDNSName(w.Zone)
		switch {
		case !a.Enabled:
			errs = append(errs, errors.New("server.acme.hosted_wildcard needs server.acme.enabled"))
		case s.BaseDomain == "" || err != nil:
			errs = append(errs, errors.New("server.acme.hosted_wildcard needs a portless DNS server.base_domain"))
		case w.Zone == "" || zerr != nil:
			errs = append(errs, errors.New("server.acme.hosted_wildcard.zone must name the DNS zone containing base_domain"))
		case w.DelegationZone == "" && base != zone && !strings.HasSuffix(base, "."+zone):
			errs = append(errs, fmt.Errorf("server.base_domain %q is not inside server.acme.hosted_wildcard.zone %q", base, zone))
		}
		if w.DelegationZone != "" {
			target, e := hostname.NormalizeDNSName(w.DelegationZone)
			if e != nil || target != zone && !strings.HasSuffix(target, "."+zone) {
				errs = append(errs, errors.New("server.acme.hosted_wildcard.delegation_zone must be inside zone"))
			}
		}
		switch w.Provider {
		case "", "digitalocean", "cloudflare":
			if w.TokenFile == "" {
				errs = append(errs, errors.New("server.acme.hosted_wildcard.token_file is required"))
			}
			if w.Provider == "cloudflare" && w.ZoneID == "" {
				errs = append(errs, errors.New("server.acme.hosted_wildcard.zone_id is required"))
			}
		case "route53":
			if w.ZoneID == "" || w.AccessKeyIDFile == "" || w.SecretAccessKeyFile == "" {
				errs = append(errs, errors.New("server.acme.hosted_wildcard route53 requires zone_id, access_key_id_file and secret_access_key_file"))
			}
		case "rfc2136":
			if _, e := netip.ParseAddrPort(w.DNSUpdateServer); e != nil {
				errs = append(errs, errors.New("server.acme.hosted_wildcard.dns_update_server must be an IP address and port"))
			}
			if w.TSIGKeyName == "" || w.TSIGSecretFile == "" {
				errs = append(errs, errors.New("server.acme.hosted_wildcard rfc2136 requires tsig_key_name and tsig_secret_file"))
			}
			if w.DNSUpdateTransport != "" && w.DNSUpdateTransport != "udp" && w.DNSUpdateTransport != "tcp" {
				errs = append(errs, errors.New("server.acme.hosted_wildcard.dns_update_transport must be udp or tcp"))
			}
		default:
			errs = append(errs, errors.New("server.acme.hosted_wildcard.provider is unsupported"))
		}
	}
	if !a.Enabled {
		return errs
	}
	if u, err := url.Parse(a.DirectoryURL); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, fmt.Errorf("server.acme.directory_url %q must be an https URL", a.DirectoryURL))
	}
	if m, err := mail.ParseAddress(a.Email); err != nil || m.Address != a.Email {
		errs = append(errs, errors.New("server.acme.email must be a valid contact address"))
	}
	if !a.TermsAccepted {
		errs = append(errs, errors.New("server.acme.terms_accepted must be true to use the CA"))
	}
	if strings.TrimSpace(a.DeploymentID) == "" {
		errs = append(errs, errors.New("server.acme.deployment_id is required and must be the same on every replica"))
	}
	switch a.Challenge {
	case "http-01":
		if a.HTTPListen == "" {
			a.HTTPListen = ":80"
		}
	case "tls-alpn-01":
		if a.HTTPListen != "" {
			errs = append(errs, errors.New("server.acme.http_listen must be empty for tls-alpn-01"))
		}
	default:
		errs = append(errs, errors.New("server.acme.challenge must be http-01 or tls-alpn-01"))
	}
	if a.Workers < 1 || a.Workers > 8 {
		errs = append(errs, fmt.Errorf("server.acme.workers %d must be between 1 and 8", a.Workers))
	}
	return errs
}

// TrustedProxies parses TrustedProxyCIDRs.
func (s Server) TrustedProxies() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range s.TrustedProxyCIDRs {
		for _, raw := range strings.Split(entry, ",") {
			if raw = strings.TrimSpace(raw); raw == "" {
				continue
			}
			p, err := netip.ParsePrefix(raw)
			if err != nil || p.Addr().Zone() != "" {
				return nil, fmt.Errorf("server.trusted_proxy_cidrs: %q is not a CIDR prefix", raw)
			}
			out = append(out, p.Masked())
		}
	}
	return out, nil
}

func (c *Config) validate() error {
	var errs []error
	switch c.Security.BreachedPasswords.Mode {
	case "off", "range":
	case "file":
		if c.Security.BreachedPasswords.File == "" {
			errs = append(errs, errors.New("security.breached_passwords.file is required in file mode"))
		}
	default:
		errs = append(errs, errors.New("security.breached_passwords.mode must be off, range or file"))
	}
	if c.UpdateCheck.Enabled {
		if u, err := url.Parse(c.UpdateCheck.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, errors.New("update_check.url must be an https URL"))
		}
	}
	if t := c.Hosting.DomainsToken; t != "" {
		switch {
		case strings.ContainsFunc(t, unicode.IsSpace):
			errs = append(errs, errors.New("hosting.domains_token must not contain whitespace"))
		case len(t) < 32:
			errs = append(errs, errors.New("hosting.domains_token must be at least 32 characters"))
		}
	}
	if v := c.Server.DomainCheck.CNAMETarget; v != "" {
		if h, err := hostname.NormalizeDNSName(v); err != nil || h != tenant.NormalizeHost(v) || strings.ContainsAny(v, ":/ ") {
			errs = append(errs, fmt.Errorf("server.domain_check.cname_target must be a host name, without scheme or port: %q", v))
		}
	}
	if c.Storage.DSN == "" {
		errs = append(errs, errors.New("storage.dsn is required"))
	}
	errs = append(errs, c.Storage.validateReplica()...)
	if c.Server.BaseDomain == "" && c.Server.SystemHost == "" {
		errs = append(errs, errors.New("server.system_host is required when server.base_domain is empty (the console's host, e.g. system.localhost:8443)"))
	}
	if u := c.Server.ReplicaURL; u != "" {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			errs = append(errs, fmt.Errorf("server.replica_url %q must be an https:// URL without a path", u))
		}
	}
	if h := c.Server.SystemHost; h != "" && (strings.ContainsAny(h, "/?#@ ") || strings.Contains(h, "://")) {
		errs = append(errs, fmt.Errorf("server.system_host %q must be a host name with an optional port, not a URL", h))
	}
	// The resolver maps <name>.<base_domain> to the tenant called name
	// before it looks at domains, so any other host under the base domain
	// could be captured by a tenant with a matching name.
	if bd, h := tenant.NormalizeHost(c.Server.BaseDomain), tenant.NormalizeHost(c.Server.SystemHost); bd != "" && h != "" &&
		strings.HasSuffix(h, "."+bd) && h != tenant.SystemName+"."+bd {
		errs = append(errs, fmt.Errorf("server.system_host %q is under server.base_domain, so it must be %s.%s (or a host outside the base domain)", c.Server.SystemHost, tenant.SystemName, bd))
	}
	if c.SeedMode != "apply" && c.SeedMode != "create_only" {
		errs = append(errs, fmt.Errorf("seed_mode %q must be apply or create_only", c.SeedMode))
	}
	if e := c.Bootstrap.AdminEmail; e != "" {
		if a, err := mail.ParseAddress(e); err != nil || a.Address != e {
			errs = append(errs, fmt.Errorf("bootstrap.admin_email %q is not a valid address", e))
		}
	}
	if _, err := c.Server.TrustedProxies(); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, c.Server.validateACME()...)
	errs = append(errs, c.Server.validateSelfSigned()...)
	if c.Server.HSTSPreload && !c.Server.HSTSIncludeSubdomains {
		errs = append(errs, errors.New("server.hsts_preload needs server.hsts_include_subdomains"))
	}
	if (c.Server.TLSCertFile == "") != (c.Server.TLSKeyFile == "") {
		errs = append(errs, errors.New("set both server.tls_cert_file and server.tls_key_file, or neither"))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level %q must be debug, info, warn or error", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format %q must be json or text", c.Log.Format))
	}
	if c.Security.MasterKey != "" && c.Security.MasterKeyFile != "" {
		errs = append(errs, errors.New("set only one of security.master_key and security.master_key_file"))
	}
	if c.Security.LoginMaxAttempts <= 0 || c.Security.LoginLockoutSeconds <= 0 {
		errs = append(errs, errors.New("security.login_max_attempts and security.login_lockout_seconds must be positive"))
	}
	sec := c.Security
	if sec.DeviceActivationTxnMaxMisses < 1 {
		errs = append(errs, errors.New("security.device_activation_txn_max_misses must be at least 1"))
	}
	if sec.DeviceActivationIPMaxMisses < 0 || sec.DeviceActivationTenantMaxMisses < 0 {
		errs = append(errs, errors.New("security.device_activation_ip_max_misses and device_activation_tenant_max_misses must not be negative"))
	}
	if sec.DeviceActivationIPMaxMisses > 0 && sec.DeviceActivationIPLockoutSeconds <= 0 {
		errs = append(errs, errors.New("security.device_activation_ip_lockout_seconds must be positive"))
	}
	if sec.DeviceActivationTenantMaxMisses > 0 && (sec.DeviceActivationTenantWindowSeconds <= 0 || sec.DeviceActivationTenantLockoutSeconds <= 0) {
		errs = append(errs, errors.New("security.device_activation_tenant_window_seconds and device_activation_tenant_lockout_seconds must be positive"))
	}
	errs = append(errs, sec.RateLimit.validate()...)
	if c.CustomDB.ModulesDir != "" && !filepath.IsAbs(c.CustomDB.ModulesDir) {
		errs = append(errs, errors.New("custom_db.modules_dir must be an absolute path"))
	}
	if c.CustomDB.MaxMemoryMB < 32 {
		errs = append(errs, fmt.Errorf("custom_db.max_memory_mb %d must be at least 32", c.CustomDB.MaxMemoryMB))
	}
	if c.CustomDB.Node == "" {
		errs = append(errs, errors.New("custom_db.node must not be empty"))
	}
	if c.CustomDB.IdleTimeout <= 0 {
		errs = append(errs, errors.New("custom_db.idle_timeout must be positive"))
	}
	errs = append(errs, c.Actions.validate()...)
	if c.Jobs.Workers < 0 {
		errs = append(errs, fmt.Errorf("jobs.workers %d must not be negative", c.Jobs.Workers))
	}
	if c.Events.Retention < 24*time.Hour {
		errs = append(errs, fmt.Errorf("events.retention %s must be at least 24h", c.Events.Retention))
	}
	if c.Events.MaxStreams < 1 {
		errs = append(errs, fmt.Errorf("events.max_streams must be positive"))
	}
	if c.Events.MaxConnections < 1 {
		errs = append(errs, fmt.Errorf("events.max_connections must be positive"))
	}
	if c.Logs.Retention < 24*time.Hour {
		errs = append(errs, fmt.Errorf("logs.retention %s must be at least 24h", c.Logs.Retention))
	}
	if c.Logs.QueueSize < 1 {
		errs = append(errs, fmt.Errorf("logs.queue_size must be positive"))
	}
	if c.Jobs.Lease < time.Second {
		errs = append(errs, fmt.Errorf("jobs.lease %s must be at least 1s", c.Jobs.Lease))
	}
	switch c.Email.Driver {
	case "log":
	case "dir":
		if c.Email.Dir == "" {
			errs = append(errs, errors.New("email.dir is required with email.driver dir"))
		}
	case "smtp":
		if c.Email.SMTP.Host == "" || c.Email.SMTP.Port <= 0 || c.Email.SMTP.Port > 65535 {
			errs = append(errs, errors.New("email.smtp.host and a valid email.smtp.port are required with email.driver smtp"))
		}
	default:
		errs = append(errs, fmt.Errorf("email.driver %q must be log, dir or smtp", c.Email.Driver))
	}
	if a, err := mail.ParseAddress(c.Email.From); err != nil || strings.ContainsAny(c.Email.From, "\r\n") || a.Address == "" {
		errs = append(errs, fmt.Errorf("email.from %q is not a valid address", c.Email.From))
	}
	for _, target := range c.Email.AllowLocalSMTP {
		host, port, err := net.SplitHostPort(target)
		portNum, portErr := strconv.Atoi(port)
		if err != nil || host == "" || host == "*" || strings.ContainsAny(host, " \t\r\n") || portErr != nil || portNum < 1 || portNum > 65535 {
			errs = append(errs, fmt.Errorf("email.allow_local_smtp entry %q must be host:port", target))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// MasterKeyBytes decodes the configured master key. It returns nil, nil
// when no key is configured.
func (s Security) MasterKeyBytes() ([]byte, error) {
	encoded := s.MasterKey
	if s.MasterKeyFile != "" {
		b, err := os.ReadFile(s.MasterKeyFile)
		if err != nil {
			return nil, fmt.Errorf("config: master key file: %w", err)
		}
		encoded = string(b)
	}
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("config: master key is not valid base64: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("config: master key must be 32 bytes, got %d", len(key))
	}
	return key, nil
}

func (a Actions) validate() []error {
	var errs []error
	if a.JobWorkers < 1 {
		errs = append(errs, errors.New("actions.job_workers must be positive"))
	}
	if a.JobPollInterval <= 0 {
		errs = append(errs, errors.New("actions.job_poll_interval must be positive"))
	}
	if a.Node == "" {
		errs = append(errs, errors.New("actions.node must not be empty"))
	}
	if a.NPMCLI != "" && !filepath.IsAbs(a.NPMCLI) {
		errs = append(errs, errors.New("actions.npm_cli must be an absolute path"))
	}
	if a.CacheDir != "" && !filepath.IsAbs(a.CacheDir) {
		errs = append(errs, errors.New("actions.cache_dir must be an absolute path"))
	}
	if u, err := url.Parse(a.Registry); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		errs = append(errs, errors.New("actions.registry must be an http or https URL"))
	}
	if a.MaxMemoryMB < 32 {
		errs = append(errs, fmt.Errorf("actions.max_memory_mb %d must be at least 32", a.MaxMemoryMB))
	}
	if a.IdleTimeout <= 0 {
		errs = append(errs, errors.New("actions.idle_timeout must be positive"))
	}
	if a.BuildTimeout <= 0 {
		errs = append(errs, errors.New("actions.build_timeout must be positive"))
	}
	if a.MaxArtifactMB < 1 || a.MaxArtifactMB > maxActionsArtifactMB {
		errs = append(errs, fmt.Errorf("actions.max_artifact_mb %d must be between 1 and %d", a.MaxArtifactMB, maxActionsArtifactMB))
	}
	if a.MaxConcurrentBuilds < 1 {
		errs = append(errs, fmt.Errorf("actions.max_concurrent_builds %d must be at least 1", a.MaxConcurrentBuilds))
	}
	return errs
}

// Compatibility switches Auth0 behaviour on where it conflicts with the
// specifications zeroauthy is certified against.
type Compatibility struct {
	// Auth0RefreshErrorStatus answers an unknown, expired, revoked or reused
	// refresh token with HTTP 403, as Auth0 does, instead of the 400 that
	// RFC 6749 section 5.2 and OpenID conformance require. The error code
	// (invalid_grant) and description are Auth0's either way.
	Auth0RefreshErrorStatus bool `koanf:"auth0_refresh_error_status"`
}

// PreviousMasterKeyBytes reads retired roots without including key data in errors.
func (s Security) PreviousMasterKeyBytes() ([][]byte, error) {
	if s.PreviousMasterKeysFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(s.PreviousMasterKeysFile)
	if err != nil {
		return nil, fmt.Errorf("config: previous master keys file: %w", err)
	}
	if len(b) > 1024*1024 {
		return nil, errors.New("config: previous master keys file too large")
	}
	var keys [][]byte
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("config: invalid previous master key on line %d", i+1)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// storageFamily names the driver family of a DSN by its scheme, never
// looking further: the DSN may carry a password.
func storageFamily(dsn string) string {
	scheme, _, _ := strings.Cut(dsn, "://")
	switch scheme {
	case "postgres", "postgresql":
		return "postgres"
	default:
		return scheme
	}
}

// validateReplica checks the replica and pool settings. Messages never
// quote a DSN.
func (s Storage) validateReplica() []error {
	var errs []error
	if s.MaxOpenConns < 1 || s.MaxOpenConns > 1000 {
		errs = append(errs, fmt.Errorf("storage.max_open_conns %d must be between 1 and 1000", s.MaxOpenConns))
	}
	if s.ReplicaDSN == "" {
		return errs
	}
	primary := storageFamily(s.DSN)
	if primary != "postgres" && primary != "mysql" {
		errs = append(errs, errors.New("storage.replica_dsn needs a PostgreSQL or MySQL storage.dsn"))
	} else if storageFamily(s.ReplicaDSN) != primary {
		errs = append(errs, errors.New("storage.replica_dsn must use the same driver as storage.dsn"))
	}
	if s.ReplicaMaxLag < time.Second || s.ReplicaMaxLag > time.Minute {
		errs = append(errs, fmt.Errorf("storage.replica_max_lag %s must be between 1s and 1m", s.ReplicaMaxLag))
	}
	return errs
}
