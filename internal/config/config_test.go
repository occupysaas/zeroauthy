package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// sysHost satisfies the system host requirement in tests about other settings.
const sysHost = "ZEROAUTHY_SERVER__SYSTEM_HOST=system.localhost"

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadFileAndEnv(t *testing.T) {
	path := writeFile(t, "zeroauthy.yaml", `
server:
  listen: ":9000"
  base_domain: auth.example.test
storage:
  dsn: memory://
seed: /etc/zeroauthy/seed.yaml
`)
	cfg, err := Load(path, []string{
		"ZEROAUTHY_SERVER__LISTEN=:9100",
		"ZEROAUTHY_SERVER__TRUST_PROXY_HEADERS=true",
		"ZEROAUTHY_LOG__LEVEL=debug",
		"UNRELATED=1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":9100" {
		t.Errorf("listen = %q, want env override :9100", cfg.Server.Listen)
	}
	if cfg.Server.BaseDomain != "auth.example.test" || cfg.Storage.DSN != "memory://" || cfg.Seed != "/etc/zeroauthy/seed.yaml" {
		t.Errorf("file values not loaded: %+v", cfg)
	}
	if !cfg.Server.TrustProxyHeaders {
		t.Error("bool env override not applied")
	}
	if cfg.Log.Level != "debug" || cfg.Log.Format != "json" {
		t.Errorf("log = %+v, want level debug (env) and format json (default)", cfg.Log)
	}
}

func TestLoadEnvOnly(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":8080" {
		t.Errorf("default listen = %q", cfg.Server.Listen)
	}
}

func TestLoadIgnoresConfigPathVariable(t *testing.T) {
	_, err := Load("", []string{
		"ZEROAUTHY_CONFIG=/some/path.yaml",
		"ZEROAUTHY_STORAGE__DSN=memory://", sysHost,
	})
	if err != nil {
		t.Fatalf("ZEROAUTHY_CONFIG must not be treated as a setting: %v", err)
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]struct {
		file string
		env  []string
		want string
	}{
		"missing dsn":      {env: nil, want: "storage.dsn is required"},
		"half tls":         {env: []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SERVER__TLS_CERT_FILE=/c.pem"}, want: "tls_cert_file and server.tls_key_file"},
		"bad level":        {env: []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_LOG__LEVEL=loud"}, want: "log.level"},
		"bad format":       {env: []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_LOG__FORMAT=xml"}, want: "log.format"},
		"both master keys": {env: []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SECURITY__MASTER_KEY=x", "ZEROAUTHY_SECURITY__MASTER_KEY_FILE=/k"}, want: "only one of"},
		"unknown env key":  {env: []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SECURITY__MASTERKEY=x"}, want: "masterkey"},
		"unknown top env":  {env: []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_BOGUS=1"}, want: "bogus"},
		"unknown file key": {file: writeFile(t, "bad.yaml", "storage:\n  dsn: memory://\nserver:\n  listn: \":1\"\n"), want: "listn"},
		"missing file":     {file: "/nonexistent/zeroauthy.yaml", want: "no such file"},
		"preload alone":    {env: []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SERVER__HSTS_PRELOAD=true"}, want: "hsts_preload needs server.hsts_include_subdomains"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(tc.file, tc.env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestMasterKeyBytes(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	enc := base64.StdEncoding.EncodeToString(key)

	got, err := Security{MasterKey: enc}.MasterKeyBytes()
	if err != nil || string(got) != string(key) {
		t.Fatalf("inline key: %v %v", got, err)
	}

	file := writeFile(t, "master.key", enc+"\n")
	got, err = Security{MasterKeyFile: file}.MasterKeyBytes()
	if err != nil || string(got) != string(key) {
		t.Fatalf("file key: %v %v", got, err)
	}

	got, err = Security{}.MasterKeyBytes()
	if err != nil || got != nil {
		t.Fatalf("unset key: %v %v", got, err)
	}

	if _, err := (Security{MasterKey: base64.StdEncoding.EncodeToString([]byte("short"))}).MasterKeyBytes(); err == nil {
		t.Fatal("short key accepted")
	}
}
func TestHSTSAndStorageTLSSettings(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost})
	if err != nil || cfg.Server.HSTS || cfg.Server.HSTSIncludeSubdomains || cfg.Server.HSTSPreload || cfg.Storage.RequireTLS {
		t.Fatalf("defaults = %+v %+v, %v", cfg.Server, cfg.Storage, err)
	}
	cfg, err = Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SERVER__HSTS=true",
		"ZEROAUTHY_SERVER__HSTS_INCLUDE_SUBDOMAINS=true", "ZEROAUTHY_SERVER__HSTS_PRELOAD=true", "ZEROAUTHY_STORAGE__REQUIRE_TLS=true"})
	if err != nil || !cfg.Server.HSTS || !cfg.Server.HSTSIncludeSubdomains || !cfg.Server.HSTSPreload || !cfg.Storage.RequireTLS {
		t.Fatalf("overrides = %+v %+v, %v", cfg.Server, cfg.Storage, err)
	}
}

func TestLoginThrottleSettings(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost})
	if err != nil || cfg.Security.LoginMaxAttempts != 10 || cfg.Security.LoginLockoutSeconds != 900 {
		t.Fatalf("defaults = %+v, %v", cfg.Security, err)
	}
	cfg, err = Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SECURITY__LOGIN_MAX_ATTEMPTS=5", "ZEROAUTHY_SECURITY__LOGIN_LOCKOUT_SECONDS=60"})
	if err != nil || cfg.Security.LoginMaxAttempts != 5 || cfg.Security.LoginLockoutSeconds != 60 {
		t.Fatalf("overrides = %+v, %v", cfg.Security, err)
	}
	if _, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SECURITY__LOGIN_MAX_ATTEMPTS=0"}); err == nil {
		t.Fatal("zero attempts accepted")
	}
}

func TestEmailSettings(t *testing.T) {
	base := "ZEROAUTHY_STORAGE__DSN=memory://"
	cfg, err := Load("", []string{base, sysHost})
	if err != nil || cfg.Email.Driver != "log" || cfg.Email.From != "zeroauthy@localhost" || cfg.Email.SMTP.Port != 587 {
		t.Fatalf("defaults = %+v, %v", cfg.Email, err)
	}
	cfg, err = Load("", []string{base, sysHost, "ZEROAUTHY_EMAIL__SMTP__PORT=2525"})
	if err != nil || cfg.Email.SMTP.Port != 2525 {
		t.Fatalf("port override = %+v, %v", cfg.Email, err)
	}
	cfg, err = Load("", []string{base, sysHost, "ZEROAUTHY_EMAIL__ALLOW_LOCAL_SMTP=127.0.0.1:2525"})
	if err != nil || len(cfg.Email.AllowLocalSMTP) != 1 || cfg.Email.AllowLocalSMTP[0] != "127.0.0.1:2525" {
		t.Fatalf("local SMTP allowlist = %+v, %v", cfg.Email.AllowLocalSMTP, err)
	}
	cases := map[string]struct {
		env  []string
		want string
	}{
		"dir without dir":              {[]string{base, sysHost, "ZEROAUTHY_EMAIL__DRIVER=dir"}, "email.dir is required"},
		"smtp without host":            {[]string{base, sysHost, "ZEROAUTHY_EMAIL__DRIVER=smtp"}, "email.smtp.host"},
		"port zero":                    {[]string{base, sysHost, "ZEROAUTHY_EMAIL__DRIVER=smtp", "ZEROAUTHY_EMAIL__SMTP__HOST=h", "ZEROAUTHY_EMAIL__SMTP__PORT=0"}, "email.smtp.port"},
		"port too large":               {[]string{base, sysHost, "ZEROAUTHY_EMAIL__DRIVER=smtp", "ZEROAUTHY_EMAIL__SMTP__HOST=h", "ZEROAUTHY_EMAIL__SMTP__PORT=70000"}, "email.smtp.port"},
		"bad driver":                   {[]string{base, sysHost, "ZEROAUTHY_EMAIL__DRIVER=pigeon"}, "email.driver"},
		"from with newline":            {[]string{base, sysHost, "ZEROAUTHY_EMAIL__FROM=a@x.test\nBcc: b@x.test"}, "email.from"},
		"invalid local SMTP allowlist": {[]string{base, sysHost, "ZEROAUTHY_EMAIL__ALLOW_LOCAL_SMTP=127.0.0.1:nope"}, "email.allow_local_smtp"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load("", tc.env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestStorageAutoMigrate(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=sqlite:///tmp/z.db", sysHost})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.AutoMigrate {
		t.Error("auto_migrate defaults to true, want false")
	}
	cfg, err = Load("", []string{"ZEROAUTHY_STORAGE__DSN=sqlite:///tmp/z.db", sysHost, "ZEROAUTHY_STORAGE__AUTO_MIGRATE=true"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Storage.AutoMigrate {
		t.Error("ZEROAUTHY_STORAGE__AUTO_MIGRATE=true not applied")
	}
}

func TestCustomDBSettings(t *testing.T) {
	base := "ZEROAUTHY_STORAGE__DSN=memory://"
	cfg, err := Load("", []string{base, sysHost})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CustomDB.Node != "node" || cfg.CustomDB.MaxMemoryMB != 256 || cfg.CustomDB.IdleTimeout != 5*time.Minute {
		t.Errorf("defaults = %+v", cfg.CustomDB)
	}
	cfg, err = Load("", []string{base, sysHost, "ZEROAUTHY_CUSTOM_DB__IDLE_TIMEOUT=30s", "ZEROAUTHY_CUSTOM_DB__MODULES_DIR=/opt/mods"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CustomDB.IdleTimeout != 30*time.Second || cfg.CustomDB.ModulesDir != "/opt/mods" {
		t.Errorf("env not applied: %+v", cfg.CustomDB)
	}
	_, err = Load("", []string{base, sysHost, "ZEROAUTHY_CUSTOM_DB__MODULES_DIR=mods"})
	if err == nil || !strings.Contains(err.Error(), "custom_db.modules_dir must be an absolute path") {
		t.Errorf("relative modules_dir: err = %v", err)
	}
	if _, err = Load("", []string{base, sysHost, "ZEROAUTHY_CUSTOM_DB__MAX_MEMORY_MB=31"}); err == nil {
		t.Error("max_memory_mb 31 accepted")
	}
}

func TestDeviceActivationSettings(t *testing.T) {
	base := "ZEROAUTHY_STORAGE__DSN=memory://"
	cfg, err := Load("", []string{base, sysHost})
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Security
	if s.DeviceActivationTxnMaxMisses != 5 || s.DeviceActivationIPMaxMisses != 10 || s.DeviceActivationIPLockoutSeconds != 900 ||
		s.DeviceActivationTenantMaxMisses != 1000 || s.DeviceActivationTenantWindowSeconds != 600 || s.DeviceActivationTenantLockoutSeconds != 60 {
		t.Fatalf("defaults = %+v", s)
	}
	if _, err := Load("", []string{base, sysHost, "ZEROAUTHY_SECURITY__DEVICE_ACTIVATION_IP_MAX_MISSES=0", "ZEROAUTHY_SECURITY__DEVICE_ACTIVATION_TENANT_MAX_MISSES=0"}); err != nil {
		t.Fatalf("zero (off) rejected: %v", err)
	}
	for _, bad := range []string{"DEVICE_ACTIVATION_IP_MAX_MISSES=-1", "DEVICE_ACTIVATION_TENANT_MAX_MISSES=-1", "DEVICE_ACTIVATION_TXN_MAX_MISSES=0"} {
		if _, err := Load("", []string{base, sysHost, "ZEROAUTHY_SECURITY__" + bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// Without a base domain the system tenant needs an explicit host (Plan 13).
func TestSystemHost(t *testing.T) {
	_, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://"})
	if err == nil || !strings.Contains(err.Error(), "server.system_host is required") {
		t.Fatalf("no base domain, no system host: err = %v", err)
	}
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__BASE_DOMAIN=auth.example.test"})
	if err != nil || cfg.Server.SystemHost != "" {
		t.Fatalf("base domain only: %+v, %v", cfg, err)
	}
	cfg, err = Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__SYSTEM_HOST=admin.localhost:8443"})
	if err != nil || cfg.Server.SystemHost != "admin.localhost:8443" {
		t.Fatalf("system host only: %+v, %v", cfg, err)
	}
	if _, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__SYSTEM_HOST=https://admin.test/"}); err == nil {
		t.Fatal("a URL was accepted as system_host")
	}
}

func TestBootstrapAdminEmail(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__SYSTEM_HOST=system.localhost"}
	cfg, err := Load("", append(base, "ZEROAUTHY_BOOTSTRAP__ADMIN_EMAIL=Admin@Example.test"))
	if err != nil || cfg.Bootstrap.AdminEmail != "Admin@Example.test" {
		t.Fatalf("%+v, %v", cfg.Bootstrap, err)
	}
	if _, err := Load("", append(base, "ZEROAUTHY_BOOTSTRAP__ADMIN_EMAIL=not an address")); err == nil {
		t.Fatal("a bad admin email was accepted")
	}
	// The bootstrap never takes a password.
	if _, err := Load("", append(base, "ZEROAUTHY_BOOTSTRAP__ADMIN_PASSWORD=x")); err == nil {
		t.Fatal("bootstrap.admin_password was accepted")
	}
}

// The resolver matches <name>.<base_domain> by tenant name before domains,
// so a system host under the base domain other than system.<base_domain>
// could be captured by a tenant with that name.
func TestSystemHostUnderBaseDomain(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__BASE_DOMAIN=Example.com"}
	for _, host := range []string{"acme.example.com", "ACME.Example.com.", "acme.example.com:443", "a.b.example.com"} {
		_, err := Load("", append(base, "ZEROAUTHY_SERVER__SYSTEM_HOST="+host))
		if err == nil || !strings.Contains(err.Error(), "system.example.com") {
			t.Errorf("system_host %q: err = %v", host, err)
		}
	}
	for _, host := range []string{"system.example.com", "System.Example.com:443", "admin.other.test", "example.com:8443"} {
		if _, err := Load("", append(base, "ZEROAUTHY_SERVER__SYSTEM_HOST="+host)); err != nil {
			t.Errorf("system_host %q: %v", host, err)
		}
	}
}

func TestSeedMode(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost}
	cfg, err := Load("", base)
	if err != nil || cfg.SeedMode != "apply" {
		t.Fatalf("default = %q, %v; want apply", cfg.SeedMode, err)
	}
	cfg, err = Load("", append(slices.Clone(base), "ZEROAUTHY_SEED_MODE=create_only"))
	if err != nil || cfg.SeedMode != "create_only" {
		t.Fatalf("env = %q, %v", cfg.SeedMode, err)
	}
	if _, err := Load("", append(slices.Clone(base), "ZEROAUTHY_SEED_MODE=sometimes")); err == nil {
		t.Error("an unknown seed_mode was accepted")
	}
}

func TestJobsSettings(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Jobs.Workers != 2 || cfg.Jobs.Lease != time.Minute {
		t.Errorf("defaults = %+v, want 2 workers and a 60s lease", cfg.Jobs)
	}
	cfg, err = Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_JOBS__WORKERS=0", "ZEROAUTHY_JOBS__LEASE=90s"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Jobs.Workers != 0 || cfg.Jobs.Lease != 90*time.Second {
		t.Errorf("jobs = %+v, want 0 workers and 90s", cfg.Jobs)
	}
	for _, env := range []string{"ZEROAUTHY_JOBS__WORKERS=-1", "ZEROAUTHY_JOBS__LEASE=0s", "ZEROAUTHY_JOBS__LEASE=500ms"} {
		if _, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, env}); err == nil {
			t.Errorf("%s was accepted", env)
		}
	}
}

func TestTrustedProxyCIDRs(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SERVER__TRUSTED_PROXY_CIDRS=10.1.2.3/8, 2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.Server.TrustedProxies()
	if err != nil || len(got) != 2 || got[0].String() != "10.0.0.0/8" || got[1].String() != "2001:db8::/32" {
		t.Fatalf("prefixes = %v, %v", got, err)
	}
	for _, bad := range []string{"10.0.0.1", "not-a-cidr", "fe80::1%eth0/64"} {
		if _, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SERVER__TRUSTED_PROXY_CIDRS=" + bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestACMEConfig(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__BASE_DOMAIN=auth.example.test"}
	on := append(slices.Clone(base), "ZEROAUTHY_SERVER__ACME__ENABLED=true", "ZEROAUTHY_SERVER__ACME__EMAIL=ops@example.test",
		"ZEROAUTHY_SERVER__ACME__TERMS_ACCEPTED=true", "ZEROAUTHY_SERVER__ACME__DEPLOYMENT_ID=prod-1", "ZEROAUTHY_SERVER__ACME__CHALLENGE=http-01")
	cfg, err := Load("", base)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Server.ACME
	if a.Enabled || a.DirectoryURL != "https://acme-v02.api.letsencrypt.org/directory" || a.Workers != 2 || a.HostedWildcard.Enabled {
		t.Fatalf("defaults = %+v", a)
	}
	if got := cfg.Server.OriginDomain(); got != "auth.example.test" {
		t.Fatalf("origin default = %q", got)
	}
	cfg, err = Load("", on)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.ACME.HTTPListen != ":80" {
		t.Fatalf("http-01 listen default = %q", cfg.Server.ACME.HTTPListen)
	}
	alpn := append(slices.Clone(on[:len(on)-1]), "ZEROAUTHY_SERVER__ACME__CHALLENGE=tls-alpn-01")
	if cfg, err := Load("", alpn); err != nil || cfg.Server.ACME.HTTPListen != "" {
		t.Fatalf("tls-alpn = %+v, %v", cfg, err)
	}
	wild := append(slices.Clone(on), "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ENABLED=true",
		"ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ZONE=example.test", "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__TOKEN_FILE=/run/secrets/do")
	if _, err := Load("", wild); err != nil {
		t.Fatalf("hosted wildcard = %v", err)
	}
	for name, env := range map[string][]string{
		"no email":         drop(on, "EMAIL"),
		"bad email":        append(drop(on, "EMAIL"), "ZEROAUTHY_SERVER__ACME__EMAIL=not an address"),
		"terms":            drop(on, "TERMS_ACCEPTED"),
		"deployment":       drop(on, "DEPLOYMENT_ID"),
		"no challenge":     drop(on, "CHALLENGE"),
		"bad challenge":    append(drop(on, "CHALLENGE"), "ZEROAUTHY_SERVER__ACME__CHALLENGE=dns-01"),
		"alpn with http":   append(slices.Clone(alpn), "ZEROAUTHY_SERVER__ACME__HTTP_LISTEN=:80"),
		"http directory":   append(slices.Clone(on), "ZEROAUTHY_SERVER__ACME__DIRECTORY_URL=http://ca.test/dir"),
		"workers 0":        append(slices.Clone(on), "ZEROAUTHY_SERVER__ACME__WORKERS=0"),
		"workers 9":        append(slices.Clone(on), "ZEROAUTHY_SERVER__ACME__WORKERS=9"),
		"wildcard off":     append(slices.Clone(base), "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ENABLED=true"),
		"wildcard zone":    drop(wild, "ZONE"),
		"wildcard token":   drop(wild, "TOKEN_FILE"),
		"zone mismatch":    append(drop(wild, "ZONE"), "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ZONE=other.test"),
		"wildcard no base": append(drop(wild, "BASE_DOMAIN"), sysHost),
		"wildcard port":    append(drop(wild, "BASE_DOMAIN"), "ZEROAUTHY_SERVER__BASE_DOMAIN=auth.example.test:8443"),
		"origin url":       append(slices.Clone(base), "ZEROAUTHY_SERVER__CUSTOM_DOMAINS__ORIGIN_DOMAIN=https://o.test"),
		"origin port":      append(slices.Clone(base), "ZEROAUTHY_SERVER__CUSTOM_DOMAINS__ORIGIN_DOMAIN=o.test:8443"),
		"unknown acme key": append(slices.Clone(on), "ZEROAUTHY_SERVER__ACME__INSECURE=true"),
		"resolver host":    append(slices.Clone(base), "ZEROAUTHY_SERVER__CUSTOM_DOMAINS__DNS_RESOLVER=dns.example.test:53"),
	} {
		if _, err := Load("", env); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// drop removes the environment entries whose key contains part.
func drop(env []string, part string) []string {
	out := []string{}
	for _, e := range env {
		if !strings.Contains(strings.SplitN(e, "=", 2)[0], part) {
			out = append(out, e)
		}
	}
	return out
}

func TestActionsSettings(t *testing.T) {
	base := "ZEROAUTHY_STORAGE__DSN=memory://"
	cfg, err := Load("", []string{base, sysHost})
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Actions
	if a.Node != "node" || a.NPMCLI != "" || a.Registry != "https://registry.npmjs.org/" || a.CacheDir != "" ||
		a.MaxMemoryMB != 256 || a.IdleTimeout != 5*time.Minute || a.BuildTimeout != 2*time.Minute ||
		a.MaxArtifactMB != 50 || a.MaxConcurrentBuilds != 2 || a.JobWorkers != 2 || a.JobPollInterval != time.Second {
		t.Errorf("defaults = %+v", a)
	}
	cfg, err = Load("", []string{base, sysHost, "ZEROAUTHY_ACTIONS__CACHE_DIR=/var/cache/za", "ZEROAUTHY_ACTIONS__NPM_CLI=/opt/npm/bin/npm-cli.js",
		"ZEROAUTHY_ACTIONS__REGISTRY=http://mirror.internal:4873/", "ZEROAUTHY_ACTIONS__BUILD_TIMEOUT=30s", "ZEROAUTHY_ACTIONS__MAX_CONCURRENT_BUILDS=4", "ZEROAUTHY_ACTIONS__JOB_WORKERS=3", "ZEROAUTHY_ACTIONS__JOB_POLL_INTERVAL=25ms"})
	if err != nil {
		t.Fatal(err)
	}
	if a := cfg.Actions; a.CacheDir != "/var/cache/za" || a.NPMCLI != "/opt/npm/bin/npm-cli.js" || a.Registry != "http://mirror.internal:4873/" ||
		a.BuildTimeout != 30*time.Second || a.MaxConcurrentBuilds != 4 || a.JobWorkers != 3 || a.JobPollInterval != 25*time.Millisecond {
		t.Errorf("env not applied: %+v", a)
	}
	for bad, want := range map[string]string{
		"CACHE_DIR=cache":             "actions.cache_dir must be an absolute path",
		"NPM_CLI=npm-cli.js":          "actions.npm_cli must be an absolute path",
		"REGISTRY=ftp://x/":           "actions.registry must be an http or https URL",
		"REGISTRY=registry.npmjs.org": "actions.registry must be an http or https URL",
		"NODE=":                       "actions.node must not be empty",
		"MAX_MEMORY_MB=31":            "actions.max_memory_mb",
		"IDLE_TIMEOUT=0s":             "actions.idle_timeout must be positive",
		"BUILD_TIMEOUT=-1s":           "actions.build_timeout must be positive",
		"MAX_ARTIFACT_MB=0":           "actions.max_artifact_mb",
		"MAX_ARTIFACT_MB=51":          "actions.max_artifact_mb",
		"MAX_CONCURRENT_BUILDS=0":     "actions.max_concurrent_builds",
		"JOB_WORKERS=0":               "actions.job_workers",
		"JOB_WORKERS=-1":              "actions.job_workers",
		"JOB_POLL_INTERVAL=0s":        "actions.job_poll_interval",
		"JOB_POLL_INTERVAL=-1s":       "actions.job_poll_interval",
	} {
		_, err := Load("", []string{base, sysHost, "ZEROAUTHY_ACTIONS__" + bad})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", bad, err, want)
		}
	}
}

func TestLogsConfig(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost}
	cfg, err := Load("", base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Logs.Retention != 30*24*time.Hour || cfg.Logs.QueueSize != 10000 || cfg.Logs.Streams.AllowInsecureHTTP || cfg.Logs.Streams.AllowPrivateNetworks {
		t.Fatalf("defaults %+v", cfg.Logs)
	}
	cfg, err = Load("", append(base, "ZEROAUTHY_LOGS__RETENTION=24h", "ZEROAUTHY_LOGS__QUEUE_SIZE=5", "ZEROAUTHY_LOGS__STREAMS__ALLOW_INSECURE_HTTP=true", "ZEROAUTHY_LOGS__STREAMS__ALLOW_PRIVATE_NETWORKS=true"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Logs.Retention != 24*time.Hour || cfg.Logs.QueueSize != 5 || !cfg.Logs.Streams.AllowInsecureHTTP || !cfg.Logs.Streams.AllowPrivateNetworks {
		t.Fatalf("overrides %+v", cfg.Logs)
	}
	for _, setting := range []string{"ZEROAUTHY_LOGS__RETENTION=23h", "ZEROAUTHY_LOGS__RETENTION=0s", "ZEROAUTHY_LOGS__QUEUE_SIZE=0", "ZEROAUTHY_LOGS__QUEUE_SIZE=-1", "ZEROAUTHY_LOGS__STREAMS__ALLOW_PRIVAT_NETWORKS=true"} {
		if _, err := Load("", append(base, setting)); err == nil {
			t.Errorf("accepted %s", setting)
		}
	}
	path := writeFile(t, "logs.yaml", "storage:\n  dsn: memory://\nserver:\n  system_host: system.localhost\nlogs:\n  retention: 48h\n  queue_size: 37\n  streams:\n    allow_insecure_http: true\n")
	cfg, err = Load(path, nil)
	if err != nil || cfg.Logs.Retention != 48*time.Hour || cfg.Logs.QueueSize != 37 {
		t.Fatalf("file %+v %v", cfg, err)
	}
}

func TestEventsConfig(t *testing.T) {
	cfg, err := Load("", []string{sysHost, "ZEROAUTHY_STORAGE__DSN=memory://"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Events.Retention != 7*24*time.Hour || cfg.Events.MaxStreams != 10 || cfg.Events.MaxConnections != 4 {
		t.Fatalf("defaults=%+v", cfg.Events)
	}
	path := writeFile(t, "events.yaml", "storage:\n  dsn: memory://\nserver:\n  system_host: system.localhost\nevents:\n  retention: 48h\n  max_streams: 3\n  max_connections: 2\n  allow_insecure_http: true\n  allow_private_networks: true\n")
	cfg, err = Load(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Events.Retention != 48*time.Hour || cfg.Events.MaxStreams != 3 || cfg.Events.MaxConnections != 2 || !cfg.Events.AllowInsecureHTTP || !cfg.Events.AllowPrivateNetworks {
		t.Fatalf("loaded=%+v", cfg.Events)
	}
	for _, v := range []string{"ZEROAUTHY_EVENTS__RETENTION=23h", "ZEROAUTHY_EVENTS__MAX_STREAMS=0", "ZEROAUTHY_EVENTS__MAX_CONNECTIONS=0"} {
		if _, err := Load("", []string{sysHost, "ZEROAUTHY_STORAGE__DSN=memory://", v}); err == nil {
			t.Fatalf("accepted %s", v)
		}
	}
}

func TestTestEndpointsRequireTestMode(t *testing.T) {
	const dsn = "ZEROAUTHY_STORAGE__DSN=memory://"
	_, err := Load("", []string{sysHost, dsn, "ZA_TEST_PHONE_ENDPOINTS=twilio=http://127.0.0.1:1"})
	if err == nil || !strings.Contains(err.Error(), "ZA_TEST_MODE=1") {
		t.Fatalf("err=%v", err)
	}
	cfg, err := Load("", []string{sysHost, dsn, "ZA_TEST_MODE=1", "ZA_TEST_PHONE_ENDPOINTS=twilio=http://127.0.0.1:1,sns=http://127.0.0.1:2,lox24=http://127.0.0.1:3"})
	if err != nil || cfg.TestPhone.Twilio != "http://127.0.0.1:1" || cfg.TestPhone.SNS != "http://127.0.0.1:2" || cfg.TestPhone.Lox24 != "http://127.0.0.1:3" || !cfg.TestPhone.Active() {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	if _, err := Load("", []string{sysHost, dsn, "ZA_TEST_MODE=1", "ZA_TEST_PHONE_ENDPOINTS=bogus=http://x"}); err == nil {
		t.Fatal("unknown provider accepted")
	}
	cfg, err = Load("", []string{sysHost, dsn})
	if err != nil || cfg.TestPhone.Active() {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
}

func TestGatewayTestEndpointRequiresTestMode(t *testing.T) {
	const dsn = "ZEROAUTHY_STORAGE__DSN=memory://"
	for _, mode := range []string{"", "ZA_TEST_MODE=0"} {
		if _, err := Load("", []string{sysHost, dsn, mode, "ZA_TEST_PHONE_ENDPOINTS=gateway=https://127.0.0.1:9183/gateway"}); err == nil {
			t.Fatal("gateway override accepted outside test mode")
		}
	}
	cfg, err := Load("", []string{sysHost, dsn, "ZA_TEST_MODE=1", "ZA_TEST_PHONE_ENDPOINTS=gateway=https://127.0.0.1:9183/gateway"})
	if err != nil || !cfg.TestPhone.Active() {
		t.Fatalf("gated gateway endpoint unavailable: %v", err)
	}
}

func TestRateLimitSettings(t *testing.T) {
	base := "ZEROAUTHY_STORAGE__DSN=memory://"
	cfg, err := Load("", []string{base, sysHost})
	if err != nil {
		t.Fatal(err)
	}
	rl := cfg.Security.RateLimit
	if !rl.Enabled || rl.MaxTrackedKeys != 50000 || rl.MaxConcurrentSecretVerifications != 0 {
		t.Fatalf("defaults = %+v", rl)
	}
	for name, g := range rl.Groups() {
		if g.Rate != 50 || g.Burst != 200 {
			t.Errorf("%s default = %+v, want 50 rps burst 200", name, g)
		}
	}
	if len(rl.Groups()) != 5 {
		t.Fatalf("groups = %v", rl.Groups())
	}

	path := writeFile(t, "zeroauthy.yaml", `
security:
  rate_limit:
    enabled: false
    max_tracked_keys: 10
    max_concurrent_secret_verifications: 3
    token: {rate: 0.5, burst: 5}
    discovery: {rate: 100, burst: 1000}
`)
	cfg, err = Load(path, []string{base, sysHost, "ZEROAUTHY_SECURITY__RATE_LIMIT__USERINFO__BURST=7"})
	if err != nil {
		t.Fatal(err)
	}
	rl = cfg.Security.RateLimit
	if rl.Enabled || rl.MaxTrackedKeys != 10 || rl.MaxConcurrentSecretVerifications != 3 ||
		rl.Token != (RateLimitGroup{Rate: 0.5, Burst: 5}) || rl.Discovery != (RateLimitGroup{Rate: 100, Burst: 1000}) ||
		rl.Userinfo != (RateLimitGroup{Rate: 50, Burst: 7}) || rl.Authorize != (RateLimitGroup{Rate: 50, Burst: 200}) {
		t.Fatalf("loaded = %+v", rl)
	}

	for _, bad := range []string{
		"RATE_LIMIT__TOKEN__RATE=0", "RATE_LIMIT__OTHER__RATE=-1", "RATE_LIMIT__AUTHORIZE__BURST=0",
		"RATE_LIMIT__MAX_TRACKED_KEYS=0", "RATE_LIMIT__MAX_CONCURRENT_SECRET_VERIFICATIONS=-1",
		"RATE_LIMIT__TOKEN__WINDOW=1", "RATE_LIMIT__PER_IP=true",
	} {
		if _, err := Load("", []string{base, sysHost, "ZEROAUTHY_SECURITY__" + bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// A disabled limiter's rates are not interpreted.
	if _, err := Load("", []string{base, sysHost, "ZEROAUTHY_SECURITY__RATE_LIMIT__ENABLED=false", "ZEROAUTHY_SECURITY__RATE_LIMIT__TOKEN__RATE=0"}); err != nil {
		t.Errorf("disabled limiter validated: %v", err)
	}
}

func TestSelfSignedTLSConfig(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost}
	cfg, err := Load("", base)
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Server; s.TLSSelfSigned || s.TLSSelfSignedCAFile != "" || len(s.TLSSelfSignedHosts) != 0 {
		t.Fatalf("self-signed defaults = %+v", s)
	}
	on := append(slices.Clone(base), "ZEROAUTHY_SERVER__TLS_SELF_SIGNED=true",
		"ZEROAUTHY_SERVER__TLS_SELF_SIGNED_CA_FILE=/shared/ca.pem",
		"ZEROAUTHY_SERVER__TLS_SELF_SIGNED_HOSTS=zeroauthy, 10.0.0.7,auth.compose.test")
	cfg, err = Load("", on)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.TLSSelfSigned || cfg.Server.TLSSelfSignedCAFile != "/shared/ca.pem" {
		t.Fatalf("self-signed = %+v", cfg.Server)
	}
	if got := cfg.Server.SelfSignedHosts(); !slices.Equal(got, []string{"zeroauthy", "10.0.0.7", "auth.compose.test"}) {
		t.Fatalf("hosts = %q", got)
	}
	yamlCfg := writeFile(t, "c.yaml", "storage: {dsn: \"memory://\"}\nserver:\n  system_host: system.localhost\n  tls_self_signed: true\n  tls_self_signed_hosts: [zeroauthy, \"::1\"]\n")
	cfg, err = Load(yamlCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Server.SelfSignedHosts(); !slices.Equal(got, []string{"zeroauthy", "::1"}) {
		t.Fatalf("yaml hosts = %q", got)
	}
	acme := []string{"ZEROAUTHY_SERVER__BASE_DOMAIN=auth.example.test", "ZEROAUTHY_SERVER__ACME__ENABLED=true", "ZEROAUTHY_SERVER__ACME__EMAIL=ops@example.test",
		"ZEROAUTHY_SERVER__ACME__TERMS_ACCEPTED=true", "ZEROAUTHY_SERVER__ACME__DEPLOYMENT_ID=prod-1", "ZEROAUTHY_SERVER__ACME__CHALLENGE=tls-alpn-01"}
	if _, err := Load("", append(slices.Clone(base), acme...)); err != nil {
		t.Fatalf("acme baseline = %v", err)
	}
	for name, env := range map[string][]string{
		"with cert files": append(slices.Clone(on), "ZEROAUTHY_SERVER__TLS_CERT_FILE=/c.pem", "ZEROAUTHY_SERVER__TLS_KEY_FILE=/k.pem"),
		"with acme":       append(slices.Clone(on), acme...),
		"ca file alone":   append(slices.Clone(base), "ZEROAUTHY_SERVER__TLS_SELF_SIGNED_CA_FILE=/shared/ca.pem"),
		"hosts alone":     append(slices.Clone(base), "ZEROAUTHY_SERVER__TLS_SELF_SIGNED_HOSTS=zeroauthy"),
		"bad host":        append(drop(on, "HOSTS"), "ZEROAUTHY_SERVER__TLS_SELF_SIGNED_HOSTS=https://zeroauthy/"),
		"host with port":  append(drop(on, "HOSTS"), "ZEROAUTHY_SERVER__TLS_SELF_SIGNED_HOSTS=zeroauthy:8443"),
	} {
		if _, err := Load("", env); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNoncompliantCompatEnvironment(t *testing.T) {
	for _, name := range []string{
		"ZEROAUTHY_COMPAT__NONCOMPLIANT_IGNORE_CLAIMS_PARAMETER",
		"ZEROAUTHY_COMPAT__NONCOMPLIANT_OPTIONAL_REDIRECT_URI",
		"ZEROAUTHY_COMPAT__NONCOMPLIANT_LOGOUT_TOKEN_TYP_JWT",
		"ZEROAUTHY_COMPAT__NONCOMPLIANT_REDIRECT_URI_CALLBACK_QUERY",
	} {
		t.Run(name, func(t *testing.T) {
			for _, raw := range []string{"", "0", "false", "1", "true"} {
				cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, name + "=" + raw})
				if err != nil {
					t.Fatalf("%s=%q: %v", name, raw, err)
				}
				on := raw == "1" || raw == "true"
				var enabled bool
				switch name {
				case "ZEROAUTHY_COMPAT__NONCOMPLIANT_IGNORE_CLAIMS_PARAMETER":
					enabled = cfg.Compat.IgnoreClaimsParameter
				case "ZEROAUTHY_COMPAT__NONCOMPLIANT_OPTIONAL_REDIRECT_URI":
					enabled = cfg.Compat.OptionalRedirectURI
				case "ZEROAUTHY_COMPAT__NONCOMPLIANT_LOGOUT_TOKEN_TYP_JWT":
					enabled = cfg.Compat.LogoutTokenTypJWT
				case "ZEROAUTHY_COMPAT__NONCOMPLIANT_REDIRECT_URI_CALLBACK_QUERY":
					enabled = cfg.Compat.RedirectURICallbackQuery
				}
				if enabled != on {
					t.Fatalf("%s=%q: enabled=%v", name, raw, enabled)
				}
			}
			_, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, name + "=private-value"})
			if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("unsafe/missing error: %v", err)
			}
		})
	}
	_, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_COMPAT__NONCOMPLIANT_IGNORE_CLAIM_PARAMETER=1"})
	if err == nil {
		t.Fatal("misspelled switch silently accepted")
	}
}

// server.replica_url (Plan 38a) must be an https:// URL without a path.
func TestReplicaURL(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://10.0.0.5:9443": true, "https://replica-a.internal/": true,
		"http://10.0.0.5:9443": false, "https://10.0.0.5/forward": false, "10.0.0.5:9443": false, "https://u:p@host": false,
	} {
		cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost, "ZEROAUTHY_SERVER__REPLICA_URL=" + url})
		if ok && (err != nil || cfg.Server.ReplicaURL != url) {
			t.Errorf("%s refused: %v", url, err)
		}
		if !ok && err == nil {
			t.Errorf("%s accepted", url)
		}
	}
}

func TestDNSProviderConfig(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__BASE_DOMAIN=auth.example.test", "ZEROAUTHY_SERVER__ACME__ENABLED=true", "ZEROAUTHY_SERVER__ACME__EMAIL=ops@example.test", "ZEROAUTHY_SERVER__ACME__TERMS_ACCEPTED=true", "ZEROAUTHY_SERVER__ACME__DEPLOYMENT_ID=prod-1", "ZEROAUTHY_SERVER__ACME__CHALLENGE=http-01", "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ENABLED=true", "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ZONE=example.test"}
	for _, provider := range []string{"digitalocean", "cloudflare", "route53", "rfc2136"} {
		t.Run(provider, func(t *testing.T) {
			env := append(slices.Clone(base), "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__PROVIDER="+provider)
			fields := map[string]string{}
			switch provider {
			case "digitalocean":
				fields["TOKEN_FILE"] = "/run/secrets/dns"
			case "cloudflare":
				fields["TOKEN_FILE"] = "/run/secrets/dns"
				fields["ZONE_ID"] = "test-zone"
			case "route53":
				fields["ACCESS_KEY_ID_FILE"] = "/run/secrets/id"
				fields["SECRET_ACCESS_KEY_FILE"] = "/run/secrets/key"
				fields["ZONE_ID"] = "test-zone"
			case "rfc2136":
				fields["TSIG_SECRET_FILE"] = "/run/secrets/tsig"
				fields["TSIG_KEY_NAME"] = "key.example.test"
				fields["DNS_UPDATE_SERVER"] = "127.0.0.1:53"
			}
			for k, v := range fields {
				env = append(env, "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__"+k+"="+v)
			}
			if _, err := Load("", env); err != nil {
				t.Fatal(err)
			}
			for k := range fields {
				if _, err := Load("", drop(env, k)); err == nil {
					t.Errorf("missing %s accepted", k)
				}
			}
		})
	}
}

func TestDNSProviderDelegationConfig(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_SERVER__BASE_DOMAIN=auth.example.test", "ZEROAUTHY_SERVER__ACME__ENABLED=true", "ZEROAUTHY_SERVER__ACME__EMAIL=ops@example.test", "ZEROAUTHY_SERVER__ACME__TERMS_ACCEPTED=true", "ZEROAUTHY_SERVER__ACME__DEPLOYMENT_ID=prod-1", "ZEROAUTHY_SERVER__ACME__CHALLENGE=http-01", "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ENABLED=true", "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__ZONE=acme.other.test", "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__TOKEN_FILE=/run/secrets/dns", "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__DELEGATION_ZONE=acme.other.test"}
	if _, err := Load("", base); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"", "acme.other.test.attacker.test", "https://acme.other.test", "other.test"} {
		env := append(drop(base, "DELEGATION_ZONE"), "ZEROAUTHY_SERVER__ACME__HOSTED_WILDCARD__DELEGATION_ZONE="+target)
		if _, err := Load("", env); err == nil {
			t.Errorf("delegation zone %q accepted", target)
		}
	}
}

func TestUpdateCheck(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost}
	cfg, err := Load("", base)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UpdateCheck.Enabled || cfg.UpdateCheck.URL != "https://api.github.com/repos/occupysaas/zeroauthy/releases?per_page=20" || cfg.UpdateCheck.AllowPrivateNetworks || cfg.UpdateCheck.FirstDelay != 0 {
		t.Fatalf("defaults = %+v", cfg.UpdateCheck)
	}
	cfg, err = Load("", append(base, "ZEROAUTHY_UPDATE_CHECK__ENABLED=false"))
	if err != nil || cfg.UpdateCheck.Enabled {
		t.Fatalf("disabled: %+v %v", cfg.UpdateCheck, err)
	}
	for _, u := range []string{"http://feed.example/releases", "ftp://x/y", "https://"} {
		if _, err := Load("", append(base, "ZEROAUTHY_UPDATE_CHECK__URL="+u)); err == nil || !strings.Contains(err.Error(), "update_check.url must be an https URL") {
			t.Errorf("%s: err = %v", u, err)
		}
	}
	// Disabled checks are not validated: an air-gapped install may leave junk.
	if _, err := Load("", append(base, "ZEROAUTHY_UPDATE_CHECK__ENABLED=false", "ZEROAUTHY_UPDATE_CHECK__URL=http://x")); err != nil {
		t.Errorf("disabled with http URL: %v", err)
	}
	// The first-poll delay is a test-mode hook only.
	cfg, err = Load("", append(base, "ZA_TEST_MODE=1", "ZA_TEST_UPDATE_CHECK_DELAY=1s"))
	if err != nil || cfg.UpdateCheck.FirstDelay != time.Second {
		t.Fatalf("test delay: %+v %v", cfg.UpdateCheck, err)
	}
	if _, err := Load("", append(base, "ZA_TEST_UPDATE_CHECK_DELAY=1s")); err == nil || !strings.Contains(err.Error(), "ZA_TEST_UPDATE_CHECK_DELAY requires ZA_TEST_MODE=1") {
		t.Fatalf("delay without test mode: %v", err)
	}
}

func TestHosting(t *testing.T) {
	base := []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost}
	cfg, err := Load("", base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hosting.DomainsToken != "" || cfg.Hosting.ManagedDomains || cfg.Server.DomainCheck.CNAMETarget != "" {
		t.Fatalf("defaults = %+v %q", cfg.Hosting, cfg.Server.DomainCheck.CNAMETarget)
	}
	tok := strings.Repeat("a", 32)
	cfg, err = Load("", append(base, "ZEROAUTHY_HOSTING__DOMAINS_TOKEN="+tok, "ZEROAUTHY_HOSTING__MANAGED_DOMAINS=true"))
	if err != nil || cfg.Hosting.DomainsToken != tok || !cfg.Hosting.ManagedDomains {
		t.Fatalf("set: %+v %v", cfg.Hosting, err)
	}
	for tok, want := range map[string]string{
		strings.Repeat("a", 31):         "hosting.domains_token must be at least 32 characters",
		strings.Repeat("a", 32) + " b":  "hosting.domains_token must not contain whitespace",
		strings.Repeat("a", 32) + "\tb": "hosting.domains_token must not contain whitespace",
		strings.Repeat("a", 32) + "\n":  "hosting.domains_token must not contain whitespace",
	} {
		if _, err := Load("", append(base, "ZEROAUTHY_HOSTING__DOMAINS_TOKEN="+tok)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", tok, err, want)
		}
	}
	cfg, err = Load("", append(base, "ZEROAUTHY_SERVER__DOMAIN_CHECK__CNAME_TARGET=cust.authrizer.com"))
	if err != nil || cfg.Server.DomainCheck.CNAMETarget != "cust.authrizer.com" {
		t.Fatalf("cname target: %q %v", cfg.Server.DomainCheck.CNAMETarget, err)
	}
	for _, v := range []string{"https://cust.authrizer.com", "cust.authrizer.com:443", "bad host"} {
		if _, err := Load("", append(base, "ZEROAUTHY_SERVER__DOMAIN_CHECK__CNAME_TARGET="+v)); err == nil || !strings.Contains(err.Error(), "server.domain_check.cname_target must be a host name") {
			t.Errorf("%q: err = %v", v, err)
		}
	}
}

func TestStorageReplicaDefaults(t *testing.T) {
	cfg, err := Load("", []string{"ZEROAUTHY_STORAGE__DSN=memory://", sysHost})
	if err != nil || cfg.Storage.ReplicaMaxLag != 2*time.Second || cfg.Storage.MaxOpenConns != 20 || cfg.Storage.ReplicaDSN != "" {
		t.Fatalf("defaults = %+v, %v", cfg.Storage, err)
	}
}

func TestStorageReplicaValidation(t *testing.T) {
	const pw = "s3cr%40et"
	pg := "postgres://u:" + pw + "@db.example.test/z?sslmode=verify-full"
	pg2 := "postgresql://u:" + pw + "@replica.example.test/z?sslmode=verify-full"
	my := "mysql://u:" + pw + "@db.example.test/z?tls=true"
	for _, tc := range []struct {
		name string
		env  []string
		ok   bool
	}{
		{"sqlite", []string{"ZEROAUTHY_STORAGE__DSN=sqlite:///tmp/z.db", "ZEROAUTHY_STORAGE__REPLICA_DSN=" + pg2}, false},
		{"memory", []string{"ZEROAUTHY_STORAGE__DSN=memory://", "ZEROAUTHY_STORAGE__REPLICA_DSN=" + pg2}, false},
		{"plugin", []string{"ZEROAUTHY_STORAGE__DSN=plugin:///bin/x", "ZEROAUTHY_STORAGE__REPLICA_DSN=" + pg2}, false},
		{"scheme mismatch", []string{"ZEROAUTHY_STORAGE__DSN=" + pg, "ZEROAUTHY_STORAGE__REPLICA_DSN=" + my}, false},
		{"lag too small", []string{"ZEROAUTHY_STORAGE__DSN=" + pg, "ZEROAUTHY_STORAGE__REPLICA_DSN=" + pg2, "ZEROAUTHY_STORAGE__REPLICA_MAX_LAG=500ms"}, false},
		{"lag too large", []string{"ZEROAUTHY_STORAGE__DSN=" + pg, "ZEROAUTHY_STORAGE__REPLICA_DSN=" + pg2, "ZEROAUTHY_STORAGE__REPLICA_MAX_LAG=2m"}, false},
		{"pool zero", []string{"ZEROAUTHY_STORAGE__DSN=" + pg, "ZEROAUTHY_STORAGE__MAX_OPEN_CONNS=0"}, false},
		{"pool too large", []string{"ZEROAUTHY_STORAGE__DSN=" + pg, "ZEROAUTHY_STORAGE__MAX_OPEN_CONNS=1001"}, false},
		{"postgres family", []string{"ZEROAUTHY_STORAGE__DSN=" + pg, "ZEROAUTHY_STORAGE__REPLICA_DSN=" + pg2, "ZEROAUTHY_STORAGE__REPLICA_MAX_LAG=1s", "ZEROAUTHY_STORAGE__MAX_OPEN_CONNS=100"}, true},
		{"mysql", []string{"ZEROAUTHY_STORAGE__DSN=" + my, "ZEROAUTHY_STORAGE__REPLICA_DSN=" + my}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load("", append([]string{sysHost}, tc.env...))
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && (strings.Contains(err.Error(), pw) || strings.Contains(err.Error(), "s3cr")) {
				t.Fatalf("error quotes the DSN: %v", err)
			}
		})
	}
}

func TestReplicaDSNIsSecret(t *testing.T) {
	if !isSecretKey("replica_dsn") || !isSecretKey("dsn") {
		t.Fatal("replica_dsn and dsn must be secret")
	}
}
