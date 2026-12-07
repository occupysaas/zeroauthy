// Package app wires configuration, storage, keys and the HTTP server.
package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/zeroauthy/zeroauthy/internal/adhub"
	"github.com/zeroauthy/zeroauthy/internal/domaincheck"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/actions"
	actionsbuild "github.com/zeroauthy/zeroauthy/internal/actions/build"
	"github.com/zeroauthy/zeroauthy/internal/authz"
	"github.com/zeroauthy/zeroauthy/internal/buildinfo"
	"github.com/zeroauthy/zeroauthy/internal/certificates"
	"github.com/zeroauthy/zeroauthy/internal/cimd"
	"github.com/zeroauthy/zeroauthy/internal/config"
	"github.com/zeroauthy/zeroauthy/internal/customdb"
	"github.com/zeroauthy/zeroauthy/internal/customdomain"
	"github.com/zeroauthy/zeroauthy/internal/dirsync"
	"github.com/zeroauthy/zeroauthy/internal/email"
	"github.com/zeroauthy/zeroauthy/internal/email/providers"
	"github.com/zeroauthy/zeroauthy/internal/emailrules"
	"github.com/zeroauthy/zeroauthy/internal/events"
	"github.com/zeroauthy/zeroauthy/internal/eventstream"
	"github.com/zeroauthy/zeroauthy/internal/federation"
	"github.com/zeroauthy/zeroauthy/internal/federation/script"
	"github.com/zeroauthy/zeroauthy/internal/httpx"
	"github.com/zeroauthy/zeroauthy/internal/identity"
	"github.com/zeroauthy/zeroauthy/internal/jobs"
	"github.com/zeroauthy/zeroauthy/internal/keys"
	"github.com/zeroauthy/zeroauthy/internal/login"
	"github.com/zeroauthy/zeroauthy/internal/logout"
	"github.com/zeroauthy/zeroauthy/internal/logs"
	"github.com/zeroauthy/zeroauthy/internal/logscrub"
	"github.com/zeroauthy/zeroauthy/internal/logstream"
	"github.com/zeroauthy/zeroauthy/internal/mfa"
	"github.com/zeroauthy/zeroauthy/internal/mgmt"
	"github.com/zeroauthy/zeroauthy/internal/myorg"
	"github.com/zeroauthy/zeroauthy/internal/netacl"
	"github.com/zeroauthy/zeroauthy/internal/noderunner"
	"github.com/zeroauthy/zeroauthy/internal/passkey"
	"github.com/zeroauthy/zeroauthy/internal/phone"
	"github.com/zeroauthy/zeroauthy/internal/protection"
	"github.com/zeroauthy/zeroauthy/internal/ratelimit"
	"github.com/zeroauthy/zeroauthy/internal/rpid"
	"github.com/zeroauthy/zeroauthy/internal/secrets"
	"github.com/zeroauthy/zeroauthy/internal/seed"
	"github.com/zeroauthy/zeroauthy/internal/selfsigned"
	"github.com/zeroauthy/zeroauthy/internal/server"
	"github.com/zeroauthy/zeroauthy/internal/session"
	"github.com/zeroauthy/zeroauthy/internal/storage"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/sqlstore"
	"github.com/zeroauthy/zeroauthy/internal/system"
	"github.com/zeroauthy/zeroauthy/internal/tenant"
	"github.com/zeroauthy/zeroauthy/internal/tenantsetup"
	"github.com/zeroauthy/zeroauthy/internal/updatecheck"
)

type App struct {
	// updates polls the releases feed for the console notice; nil when
	// update_check is off.
	updates      *updatecheck.Checker
	keyHierarchy *keys.TenantWrapper
	logout       *logout.Service
	cfg          *config.Config
	log          *slog.Logger
	store        store.Store
	runner       *customdb.NodeRunner
	builds       *actionsbuild.Manager // Actions dependency builds
	actions      *noderunner.Pool      // Actions flow processes
	profiles     *script.Runner        // nil when profile scripts cannot run
	actionJobs   *actions.Worker
	dirSync      *dirsync.Syncer // Plan 37c Phase C directory provisioning
	jobs         *jobs.Runner
	logs         *logs.AsyncRecorder
	aclSummary   *netacl.Summary // Plan 38c acls_summary windows
	mfa          *mfa.Service
	passkeys     *passkey.Service
	logPurge     *logs.Purger
	logStreams   *logstream.Worker
	eventPurge   *events.Purger
	eventStreams *eventstream.Worker
	handler      http.Handler
	breachFile   *protection.FileChecker
	// tls serves certificates when ACME is on; nil keeps static or
	// externally terminated TLS exactly as configured.
	tls *certificates.Manager
	// selfSigned serves throwaway test certificates (server.tls_self_signed);
	// nil otherwise.
	selfSigned *selfsigned.Authority
	// acme issues and renews managed certificates; domains proves ownership
	// for it. Both are nil when ACME is off.
	acme    *certificates.Worker
	domains *customdomain.Service
}

// Option adjusts construction from Go code only. No option is reachable from
// configuration, the environment, seed files or any API.
type Option func(*options)

type options struct {
	federation func() *federation.Providers
}

// WithFederationProviders replaces the production federation transport. It
// exists for local fixture harnesses that pin provider endpoints and trust
// roots; profile scripts are still attached by the app.
func WithFederationProviders(f func() *federation.Providers) Option {
	return func(o *options) { o.federation = f }
}

func New(ctx context.Context, cfg *config.Config, log *slog.Logger, opts ...Option) (*App, error) {
	log = slog.New(logscrub.Handler(log.Handler()))
	// The master key is checked before the store is opened, so a missing key
	// never leaves a created or migrated database behind.
	masterKey, err := MasterKey(cfg, log)
	if err != nil {
		return nil, err
	}
	for _, d := range []struct{ key, dsn string }{{"storage.dsn", cfg.Storage.DSN}, {"storage.replica_dsn", cfg.Storage.ReplicaDSN}} {
		if d.dsn == "" {
			continue
		}
		risk := sqlstore.TransportRisk(d.dsn)
		if risk == "" {
			continue
		}
		if d.key != "storage.dsn" {
			risk = d.key + ": " + risk
		}
		if cfg.Storage.RequireTLS {
			return nil, errors.New("app: storage.require_tls is set and " + risk)
		}
		log.Warn("storage: " + risk + "; storage.require_tls=true refuses such connections")
	}
	st, err := storage.OpenWith(ctx, cfg.Storage.DSN, sqlstore.Options{
		MaxOpenConns:  cfg.Storage.MaxOpenConns,
		ReplicaDSN:    cfg.Storage.ReplicaDSN,
		ReplicaMaxLag: cfg.Storage.ReplicaMaxLag,
		Logger:        log,
	})
	if err != nil {
		return nil, err
	}
	if err := prepareSchema(ctx, cfg, log, st); err != nil {
		_ = st.Close()
		return nil, err
	}
	a, err := build(ctx, cfg, log, st, masterKey, opts...)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return a, nil
}

// prepareSchema migrates (storage.auto_migrate) or verifies the schema of
// drivers that have one. serve never runs against a schema that is behind
// this binary, nor one ahead of it by a migration that breaks older binaries.
func prepareSchema(ctx context.Context, cfg *config.Config, log *slog.Logger, st store.Store) error {
	m, ok := st.(storage.Migrator)
	if !ok {
		return nil
	}
	if cfg.Storage.AutoMigrate {
		if err := m.Migrate(ctx); err != nil {
			return err
		}
	} else if err := m.CheckSchema(ctx); err != nil {
		return err
	}
	if v, ok := st.(interface {
		SchemaVersion(context.Context) (int64, error)
	}); ok {
		version, err := v.SchemaVersion(ctx)
		if err != nil {
			return err
		}
		log.Info("storage schema ready", "schema_version", version, "auto_migrate", cfg.Storage.AutoMigrate)
	}
	if s, ok := st.(interface {
		SchemaStatus(context.Context) (store.SchemaStatus, error)
	}); ok {
		status, err := s.SchemaStatus(ctx)
		if err != nil {
			return err
		}
		if status.Version > status.Latest {
			log.Warn("database schema is newer than this binary but compatible", "schema", status.Version, "binary", status.Latest)
		}
	}
	return nil
}

// MasterKey returns the configured master key. Persistent storage
// requires one; memory storage gets an ephemeral key.
func MasterKey(cfg *config.Config, log *slog.Logger) ([]byte, error) {
	masterKey, err := cfg.Security.MasterKeyBytes()
	if err != nil || masterKey != nil {
		return masterKey, err
	}
	if !strings.HasPrefix(cfg.Storage.DSN, "memory:") {
		return nil, errors.New("app: security.master_key or security.master_key_file is required with persistent storage")
	}
	log.Warn("no master key configured; using an ephemeral key (acceptable only with memory storage)")
	masterKey = make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		return nil, err
	}
	return masterKey, nil
}

func build(ctx context.Context, cfg *config.Config, log *slog.Logger, st store.Store, masterKey []byte, opts ...Option) (*App, error) {
	cfg.Compat.Warn(log)
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	if err := store.CheckRefreshTokensIISupport(ctx, st); err != nil {
		if !errors.Is(err, store.ErrRefreshTokensIIUnavailable) {
			return nil, fmt.Errorf("app: refresh token storage capability: %w", err)
		}
		log.Warn("storage plugin lacks refresh_tokens_ii.v1; refresh token rotation uses legacy leeway semantics")
	}
	if capable, ok := st.(store.RBACSupporter); ok {
		if err := capable.CheckRBACSupport(ctx); err != nil {
			return nil, fmt.Errorf("app: RBAC storage capability required: %w", err)
		}
	}
	if capable, ok := st.(store.ActionsSupporter); ok {
		if err := capable.CheckActionsSupport(ctx); err != nil {
			return nil, fmt.Errorf("app: Actions storage capability required: %w", err)
		}
	}
	if capable, ok := st.(store.OrganizationsSupporter); ok {
		// Unlike RBAC and Actions this is not fatal: an older plugin starts
		// with Organizations disabled (routes answer 501) and no data scan.
		if err := capable.CheckOrganizationsSupport(ctx); err != nil {
			log.Warn("storage plugin lacks the Organizations capability; Organizations are disabled", "error", err)
		}
	}
	if err := federation.PreflightMicrosoftIdentities(ctx, st); err != nil {
		return nil, err
	}
	previous, err := cfg.Security.PreviousMasterKeyBytes()
	if err != nil {
		return nil, err
	}
	wrapper, err := keys.NewTenantWrapper(ctx, st, masterKey, previous)
	if err != nil {
		return nil, err
	}
	wrapper.TLSDeploymentID = cfg.Server.ACME.DeploymentID
	wrapper.TLSDirectoryURL = cfg.Server.ACME.DirectoryURL
	if n, err := wrapper.RewrapRoots(ctx); err != nil {
		return nil, fmt.Errorf("app: %w", err)
	} else {
		log.Info("key hierarchy root rewrap completed", "rewrapped", n)
	}
	if err := keys.CheckMasterKey(ctx, st, wrapper); err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}
	// /readyz reports the schema state; read it from the SQL store itself,
	// before wrapping hides its type.
	var schemaStatus func(context.Context) (store.SchemaStatus, error)
	if s, ok := st.(interface {
		SchemaStatus(context.Context) (store.SchemaStatus, error)
	}); ok {
		schemaStatus = s.SchemaStatus
	}
	st = events.Wrap(st, events.Config{Retention: cfg.Events.Retention, MaxStreams: cfg.Events.MaxStreams, MaxConnections: cfg.Events.MaxConnections, AllowPrivateNetworks: cfg.Events.AllowPrivateNetworks, AllowInsecureHTTP: cfg.Events.AllowInsecureHTTP})
	km := keys.NewManager(st.SigningKeys(), wrapper)

	systemHost := tenant.SystemHost(cfg.Server.BaseDomain, cfg.Server.SystemHost)
	if cfg.Server.TrustProxyHeaders && len(cfg.Server.TrustedProxyCIDRs) == 0 {
		log.Warn("server.trust_proxy_headers without server.trusted_proxy_cidrs is deprecated: forwarded headers are trusted from every peer")
	}
	if err := tenantsetup.ReconcileDomains(ctx, st, cfg.Server.BaseDomain, systemHost, cfg.Server.OriginDomain()); err != nil {
		return nil, fmt.Errorf("app: domain reconciliation: %w", err)
	}
	// Seed Actions build outside the ordinary seed transaction. Keep this
	// manager for the runtime so configuration and artifacts are identical.
	builds, err := actionsbuild.New(cfg.Actions, st, log)
	if err != nil {
		return nil, err
	}
	buildsOwned := false
	defer func() {
		if !buildsOwned {
			builds.Close()
		}
	}()
	var seedCIMD map[string][]string
	if cfg.Seed != "" {
		f, err := seed.Load(cfg.Seed)
		if err != nil {
			return nil, err
		}
		f.Mode = seed.Mode(cfg.SeedMode)
		if err := f.CheckSystemHost(systemHost); err != nil {
			return nil, err
		}
		if err := f.CheckManagementAPI(cfg.Server.BaseDomain); err != nil {
			return nil, err
		}
		if err := seed.ApplyWithActions(ctx, st, f, time.Now, wrapper, &actions.Engine{Store: st, Builds: builds, Secrets: wrapper, Log: log}, seed.Options{EventsMaxStreams: cfg.Events.MaxStreams, RPIDPolicy: rpid.Policy{BaseDomain: cfg.Server.BaseDomain, SystemHost: systemHost, OriginSuffix: cfg.Server.OriginDomain(), RestrictShared: cfg.Security.WebAuthn.RestrictSharedRPIDs}}); err != nil {
			return nil, err
		}
		seedCIMD = f.CIMDClients()
		log.Info("applied seed", "file", cfg.Seed, "mode", cfg.SeedMode, "tenants", len(f.Tenants))
	}
	if _, err := system.Ensure(ctx, st, system.Config{Host: systemHost, Wrapper: wrapper}); err != nil {
		return nil, err
	}
	tlsManager, err := certificateManager(ctx, cfg, st, wrapper)
	if err != nil {
		return nil, err
	}
	selfSigned, err := selfSignedAuthority(ctx, cfg, st, systemHost, log)
	if err != nil {
		return nil, err
	}
	domains, err := domainService(cfg, st, tlsManager, systemHost, log)
	if err != nil {
		return nil, err
	}
	acmeWorker, err := certificateWorker(cfg, tlsManager, domains)
	if err != nil {
		return nil, err
	}
	if err := seed.InitializeProtection(ctx, st, cfg.Security, log); err != nil {
		return nil, err
	}
	if err := bootstrapOperator(ctx, st, cfg.Bootstrap.AdminEmail, log); err != nil {
		return nil, err
	}

	tenants, err := st.Tenants().List(ctx)
	if err != nil {
		return nil, err
	}
	for _, tn := range tenants {
		if err := emailrules.BackfillProvider(ctx, st.EmailProviders(), wrapper, tn.ID); err != nil {
			return nil, fmt.Errorf("app: upgrade email provider for tenant %q: %w", tn.Name, err)
		}
		if err := tenantsetup.UpgradeManagementAPIName(ctx, st, tn, cfg.Server.BaseDomain); err != nil {
			return nil, fmt.Errorf("app: upgrade Management API for tenant %q: %w", tn.Name, err)
		}
		if err := tenantsetup.UpgradeManagementAPIScopes(ctx, st, tn, cfg.Server.BaseDomain); err != nil {
			return nil, fmt.Errorf("app: upgrade Management API scopes for tenant %q: %w", tn.Name, err)
		}
		if err := tenantsetup.UpgradeMyOrgAPIScopes(ctx, st, tn); err != nil {
			return nil, fmt.Errorf("app: upgrade My Organization API scopes for tenant %q: %w", tn.Name, err)
		}
		if err := km.Ensure(ctx, tn.ID); err != nil {
			return nil, fmt.Errorf("app: signing keys for tenant %q: %w", tn.Name, err)
		}
	}

	mailer, err := email.New(cfg.Email, log)
	if err != nil {
		return nil, err
	}
	emailRenderer, err := email.NewRenderer()
	if err != nil {
		return nil, err
	}
	logsConfig := logs.Config{
		Retention: cfg.Logs.Retention, QueueSize: cfg.Logs.QueueSize,
		Streams: logs.StreamsConfig{
			AllowInsecureHTTP:    cfg.Logs.Streams.AllowInsecureHTTP,
			AllowPrivateNetworks: cfg.Logs.Streams.AllowPrivateNetworks,
		},
	}
	recorder := logs.NewRecorder(st, logsConfig, log)
	tenantEmail := &email.Service{Recorder: recorder, Store: st, Wrapper: wrapper, Renderer: emailRenderer, Providers: &providers.Factory{LocalSMTPAllowlist: cfg.Email.AllowLocalSMTP}, Fallback: mailer, DefaultFrom: cfg.Email.From}
	mfaService := mfa.NewService(st, wrapper, tenantEmail, st.Protection(), log, nil)
	mfaService.Recorder = recorder
	passkeyService := passkey.NewService(st, rpid.Policy{BaseDomain: cfg.Server.BaseDomain, SystemHost: systemHost, OriginSuffix: cfg.Server.OriginDomain(), RestrictShared: cfg.Security.WebAuthn.RestrictSharedRPIDs, Log: log}, nil)
	if cfg.Email.Driver == "" || cfg.Email.Driver == "log" {
		log.Warn("email.driver is log: emails are written to the server log and not delivered; reset links are redacted unless email.log_links is true")
	}

	// The runner starts no Node process until a script runs.
	cfg.CustomDB.Unsandboxed = cfg.Runner.Unsandboxed
	cfg.Actions.Unsandboxed = cfg.Runner.Unsandboxed
	runner, err := customdb.NewNodeRunner(cfg.CustomDB, log)
	if err != nil {
		return nil, err
	}
	if err := checkCustomDB(ctx, st, tenants, runner, log); err != nil {
		_ = runner.Close()
		return nil, err
	}

	// The workers send verification and import completion emails through
	// the same mailer kind as the Management API's users routes.
	exportKey, err := secrets.DeriveKey(masterKey, mgmt.ExportLinkInfo)
	if err != nil {
		return nil, err
	}
	domainCheckKey, err := secrets.DeriveKey(masterKey, domaincheck.KeyInfo)
	if err != nil {
		return nil, err
	}
	domainChecker, err := newDomainChecker(cfg, domainCheckKey, selfSigned)
	if err != nil {
		return nil, err
	}
	jobRunner := &jobs.Runner{
		Recorder: recorder, Store: st, Workers: cfg.Jobs.Workers, LeaseFor: cfg.Jobs.Lease, Log: log,
		Processors: map[store.JobType]jobs.Processor{
			store.JobVerificationEmail: jobs.VerifyEmail{
				Sender: &login.VerificationMailer{Recorder: recorder, Store: st, Mailer: mailer, Email: tenantEmail, BaseDomain: cfg.Server.BaseDomain, Log: log},
				Log:    log,
			},
			store.JobUsersImport: jobs.Importer{Mailer: mailer, Email: tenantEmail, Log: log, Wrapper: wrapper},
			store.JobUsersExport: jobs.Exporter{View: mgmt.UserJSON, Log: log},
		},
		Sweeps: []jobs.Sweep{{Name: "expired jobs", Every: sweepInterval,
			Run: func(ctx context.Context, st store.Store, now time.Time) error {
				_, err := jobs.SweepExpired(ctx, st.Jobs(), now)
				return err
			}}, {Name: "actions continuations", Every: time.Minute,
			Run: func(ctx context.Context, st store.Store, now time.Time) error {
				_, err := actions.PurgeContinue(ctx, st, now)
				return err
			}}},
	}

	var checker protection.BreachChecker
	var breachFile *protection.FileChecker
	switch cfg.Security.BreachedPasswords.Mode {
	case "", "off":
	case "range":
		checker = protection.NewRangeChecker(nil)
	case "file":
		breachFile, err = protection.NewFileChecker(cfg.Security.BreachedPasswords.File)
		if err != nil {
			_ = runner.Close()
			return nil, fmt.Errorf("app: breached password corpus unavailable or invalid")
		}
		checker = breachFile
	default:
		_ = runner.Close()
		return nil, fmt.Errorf("app: invalid breached password mode")
	}
	// Social login: a bounded production network policy, and the restricted
	// profile script runner when Node can prove network denial. Without it
	// custom OAuth2 login alone is unavailable.
	providers := federation.NewProviders(federation.NetworkPolicy{}, nil)
	if o.federation != nil {
		providers = o.federation()
	}
	cimdRegistrar := &cimd.Registrar{Store: st, Fetcher: cimd.NewFetcher(providers.Policy())}
	registerSeedCIMD(ctx, st, cimdRegistrar, seedCIMD, log)
	profiles, err := script.NewRunner(script.Config{Node: cfg.CustomDB.Node}, script.NewBroker(providers.HTTPClient()))
	if err == nil {
		if perr := profiles.Probe(); perr != nil {
			log.Warn("custom OAuth2 profile scripts unavailable", "reason", perr)
		}
		providers.WithScripts(profiles)
	} else {
		log.Warn("custom OAuth2 profile scripts unavailable", "reason", err)
		profiles = nil
	}
	// Actions flows run in their own Node processes, started on first use.
	actionsRunner, err := actions.NewRunner(cfg.Actions, builds, log)
	if err != nil {
		builds.Close()
		_ = runner.Close()
		if profiles != nil {
			_ = profiles.Close()
		}
		return nil, err
	}
	logoutService := &logout.Service{Store: st, Wrapper: wrapper, Keys: km, Compat: cfg.Compat, Recorder: recorder, AllowPrivateNetworks: cfg.Logs.Streams.AllowPrivateNetworks}
	engine := &actions.Engine{BackchannelLogout: logoutService, Recorder: recorder, Store: st, Runner: actionsRunner, Builds: builds, Secrets: wrapper, Log: log}
	phoneDispatcher := &phone.Dispatcher{Store: st, Wrapper: wrapper, Actions: engine}
	mfaService.Phone = phoneDispatcher
	tenantEmail.Actions = engine
	engine.InvitationEmail = tenantEmail
	flows := &federation.FlowService{Service: federation.Service{Wrapper: wrapper}, Store: st, Providers: providers, Log: log}
	// Tenant network ACLs (Plan 38c): one enforcer for every router, its
	// matches counted into 10-minute acls_summary logs.
	aclSummary := &netacl.Summary{Store: st, Recorder: recorder}
	aclEnforcer := &netacl.Enforcer{Store: st, TrustProxy: cfg.Server.TrustProxyHeaders, JA3Header: cfg.TrustedJA3Header, JA4Header: cfg.TrustedJA4Header, Count: aclSummary.Count, Log: log}
	adService := &adhub.Service{Store: st, Wrapper: wrapper, Log: log, TrustProxyHeaders: cfg.Server.TrustProxyHeaders}
	adService.Hub = &adhub.Hub{Service: adService, ReplicaID: adhub.NewReplicaID(), ReplicaURL: cfg.Server.ReplicaURL}
	replicaClient, err := adhub.ReplicaClient(cfg.Server.ReplicaCAFile)
	if err != nil {
		return nil, fmt.Errorf("server.replica_ca_file: %w", err)
	}
	adService.Hub.Forward = adService.Hub.ForwardOver(replicaClient)
	dirSyncer := &dirsync.Syncer{Store: st, Wrapper: wrapper, Providers: providers, Log: log,
		EndSessions: func(ctx context.Context, tx store.Store, tid, uid string) error {
			return logoutService.WithStore(tx).EndUserSessions(ctx, tid, uid, logout.SessionRevoked)
		}}
	sec := cfg.Security
	buildsOwned = true
	eventDeliveryWorker := eventstream.NewWorker(st, wrapper, events.Config{AllowPrivateNetworks: cfg.Events.AllowPrivateNetworks, AllowInsecureHTTP: cfg.Events.AllowInsecureHTTP}, nil, eventstream.NewActionRunner(engine), log)
	var updates *updatecheck.Checker
	var updateSource mgmt.UpdateSource // a nil *Checker here would compare non-nil
	if cfg.UpdateCheck.Enabled {
		updates = updatecheck.New(updatecheck.Config{URL: cfg.UpdateCheck.URL, Current: buildinfo.Version,
			AllowPrivateNetworks: cfg.UpdateCheck.AllowPrivateNetworks, FirstDelay: cfg.UpdateCheck.FirstDelay})
		updateSource = updates
	}
	return &App{
		updates:      updates,
		keyHierarchy: wrapper,
		logout:       logoutService,
		profiles:     profiles,
		tls:          tlsManager,
		selfSigned:   selfSigned,
		acme:         acmeWorker,
		domains:      domains,
		cfg:          cfg,
		log:          log,
		store:        st,
		runner:       runner,
		builds:       builds,
		actions:      actionsRunner,
		dirSync:      dirSyncer,
		actionJobs:   &actions.Worker{Engine: engine, Store: st, Workers: cfg.Actions.JobWorkers, Poll: cfg.Actions.JobPollInterval},
		jobs:         jobRunner,
		logs:         recorder,
		mfa:          mfaService,
		passkeys:     passkeyService,
		logPurge:     logs.NewPurger(st, logsConfig, log),
		logStreams:   logstream.NewWorker(st, wrapper, logsConfig, nil, log),
		eventPurge:   events.NewPurger(st, events.Config{Retention: cfg.Events.Retention}, log),
		eventStreams: eventDeliveryWorker,
		breachFile:   breachFile,
		aclSummary:   aclSummary,
		handler: server.New(server.Deps{
			Updates:             updateSource,
			HostingDomainsToken: cfg.Hosting.DomainsToken,
			HostingManaged:      cfg.Hosting.ManagedDomains,
			CNAMETarget:         cfg.Server.DomainCheck.CNAMETarget,
			Schema:              schemaStatus,
			NetworkACLs:         aclEnforcer,
			Logout:              logoutService,
			Compat:              cfg.Compat,
			MFA:                 mfaService,
			Passkeys:            passkeyService,
			LogsConfig:          logsConfig,
			EventDeliverer:      eventDeliveryWorker,
			EventsConfig:        events.Config{Retention: cfg.Events.Retention, MaxStreams: cfg.Events.MaxStreams, MaxConnections: cfg.Events.MaxConnections, AllowPrivateNetworks: cfg.Events.AllowPrivateNetworks, AllowInsecureHTTP: cfg.Events.AllowInsecureHTTP},
			Recorder:            recorder,
			Store:               st,
			Keys:                km,
			Resolver:            tenant.NewResolver(st.Tenants(), cfg.Server.BaseDomain, cfg.Server.TrustProxyHeaders),
			Sessions:            &session.Manager{Store: st, TrustProxyHeaders: cfg.Server.TrustProxyHeaders},
			Log:                 log,
			Mailer:              mailer,
			EmailService:        tenantEmail,
			JobNotify:           jobRunner.Notify,
			ExportKey:           exportKey,
			DomainCheckKey:      domainCheckKey,
			DomainChecker:       domainChecker,
			Wrapper:             wrapper,
			Scripts:             &customdb.Client{Exec: runner, Wrapper: wrapper},
			Federation:          flows,
			AD:                  adService,
			CIMD:                cimdRegistrar,
			Actions:             engine,
			Phone:               phoneDispatcher,

			Protection:       &protection.Service{Store: st, Log: log, BreachChecker: checker, Wrapper: wrapper, Notifier: tenantEmail},
			TrustedJA3Header: cfg.TrustedJA3Header, TrustedJA4Header: cfg.TrustedJA4Header,
			TrustProxyHeaders:   cfg.Server.TrustProxyHeaders,
			BaseDomain:          cfg.Server.BaseDomain,
			SystemHost:          systemHost,
			RestrictSharedRPIDs: cfg.Security.WebAuthn.RestrictSharedRPIDs,
			Domains:             domains,
			OrgDomainDNS:        orgDomainResolver(cfg, log),

			RateLimit:         rateLimit(sec.RateLimit),
			LegacySecretSlots: ratelimit.NewSecretVerifications(sec.RateLimit.MaxConcurrentSecretVerifications),

			Auth0RefreshErrorStatus: cfg.Compatibility.Auth0RefreshErrorStatus,

			DeviceTxnThrottle: identity.NewThrottle(sec.DeviceActivationTxnMaxMisses, authz.TxnLifetime, authz.TxnLifetime),
			DeviceIPThrottle: identity.NewThrottleOrOff(sec.DeviceActivationIPMaxMisses,
				seconds(sec.DeviceActivationIPLockoutSeconds), seconds(sec.DeviceActivationIPLockoutSeconds)),
			DeviceTenantThrottle: identity.NewThrottleOrOff(sec.DeviceActivationTenantMaxMisses,
				seconds(sec.DeviceActivationTenantWindowSeconds), seconds(sec.DeviceActivationTenantLockoutSeconds)),
		}),
	}, nil
}

// rateLimit builds the Authentication API limiter from security.rate_limit.
func rateLimit(c config.RateLimit) *ratelimit.Middleware {
	groups := map[ratelimit.Group]ratelimit.Rate{}
	for name, g := range c.Groups() {
		groups[ratelimit.Group(name)] = ratelimit.Rate{PerSecond: g.Rate, Burst: g.Burst}
	}
	return ratelimit.New(ratelimit.Config{Enabled: c.Enabled, MaxKeys: c.MaxTrackedKeys, Groups: groups})
}

// bootstrapOperator creates the first operator from bootstrap.admin_email
// when the system tenant has none, and delivers its setup link in a private file.
func bootstrapOperator(ctx context.Context, st store.Store, email string, log *slog.Logger) error {
	link, err := system.Bootstrap(ctx, st, email)
	if err != nil || link == "" {
		return err
	}
	// The link is a credential, so keep it out of every server-log sink.
	// CreateTemp gives each bootstrap a unique owner-only (0600) file.
	file, err := os.CreateTemp("", "zeroauthy-operator-setup-*")
	if err != nil {
		return errors.New("app: could not save private operator setup file")
	}
	_, writeErr := fmt.Fprintf(file, "Open this one-time operator setup link within 1 hour to choose a password:\n%s\n\nKeep this file private and delete it after use.\n", link)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(file.Name())
		return errors.New("app: could not save private operator setup file")
	}
	// Keep the file after server shutdown: the operator may still need delivery.
	log.Warn("created the first console operator from bootstrap.admin_email; read the private setup file within an hour and delete it after use",
		"email", email, "setup_file", file.Name(), "expires_in", system.SetupLinkLifetime.String())
	return nil
}

// checkCustomDB warns once when a tenant has a customized connection and
// Node.js cannot run scripts. The server still starts: other tenants and
// connections keep working, and those connections fail per request.
func checkCustomDB(ctx context.Context, st store.Store, tenants []*store.Tenant, runner *customdb.NodeRunner, log *slog.Logger) error {
	for _, tn := range tenants {
		conns, _, err := st.Connections().List(ctx, tn.ID, store.ConnectionFilter{}, store.Page{})
		if err != nil {
			return err
		}
		for _, c := range conns {
			if !identity.IsCustom(c) {
				continue
			}
			if err := runner.Probe(); err != nil {
				log.Warn("custom database connections cannot run their scripts until Node.js is available (the check is cached: restart zeroauthy after installing or upgrading Node.js)",
					"tenant", tn.Name, "connection", c.Name, "err", err)
			}
			return nil
		}
	}
	return nil
}

func (a *App) Handler() http.Handler { return a.handler }

// httpServer builds the http.Server with explicit timeouts so slow clients
// cannot hold connections open indefinitely.
func (a *App) httpServer() *http.Server {
	return &http.Server{
		Addr: a.cfg.Server.Listen,
		Handler: httpx.HSTS(httpx.HSTSConfig{
			Proxied: a.cfg.Server.HSTS, IncludeSubDomains: a.cfg.Server.HSTSIncludeSubdomains, Preload: a.cfg.Server.HSTSPreload,
		}, a.handler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

// certificateManager builds the ACME-mode certificate manager, after the
// registry is reconciled, and checks that every canonical and system host is
// covered by the static certificate or the hosted wildcard.
func certificateManager(ctx context.Context, cfg *config.Config, st store.Store, w keys.Wrapper) (*certificates.Manager, error) {
	a := cfg.Server.ACME
	if !a.Enabled {
		return nil, nil
	}
	var static []tls.Certificate
	if cfg.Server.TLSCertFile != "" {
		c, err := tls.LoadX509KeyPair(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("app: static TLS certificate: %w", err)
		}
		static = append(static, c)
	}
	m, err := certificates.NewManager(st, w, certificates.Config{
		DeploymentID: a.DeploymentID, DirectoryURL: a.DirectoryURL, BaseDomain: cfg.Server.BaseDomain,
		HostedWildcard: a.HostedWildcard.Enabled, Static: static,
	}, time.Now)
	if err != nil {
		return nil, err
	}
	if err := m.ValidateCoverage(ctx); err != nil {
		return nil, fmt.Errorf("app: TLS coverage: %w", err)
	}
	return m, nil
}

// newDomainChecker builds the console's domain status checker. It trusts the
// self-signed test CA when server.tls_self_signed is on.
func newDomainChecker(cfg *config.Config, key []byte, ss *selfsigned.Authority) (*domaincheck.Checker, error) {
	var roots []*x509.Certificate
	if ss != nil {
		block, _ := pem.Decode(ss.CACertPEM())
		if block == nil {
			return nil, errors.New("app: self-signed CA certificate is not PEM")
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("app: self-signed CA certificate: %w", err)
		}
		roots = append(roots, ca)
	}
	return domaincheck.New(domaincheck.Config{Key: key, AllowPrivateNetworks: cfg.Server.DomainCheck.AllowPrivateNetworks, RootCAs: roots}), nil
}

// selfSignedAuthority builds the in-memory test CA (server.tls_self_signed).
// Its startup certificate covers loopback, the system host, the base domain
// and its wildcard, every tenant domain registered now and the configured
// extra hosts; tenant domains added later get certificates on demand.
func selfSignedAuthority(ctx context.Context, cfg *config.Config, st store.Store, systemHost string, log *slog.Logger) (*selfsigned.Authority, error) {
	s := cfg.Server
	if !s.TLSSelfSigned {
		return nil, nil
	}
	log.Warn("server.tls_self_signed is on: serving HTTPS from a throwaway CA generated at startup; this is for testing only, never production")
	hosts := []string{"localhost", "127.0.0.1", "::1", systemHost}
	if s.BaseDomain != "" {
		base := tenant.NormalizeHost(s.BaseDomain)
		if h, _, err := net.SplitHostPort(base); err == nil {
			base = h
		}
		hosts = append(hosts, base, "*."+base)
	}
	tenants, err := st.Tenants().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("app: self-signed TLS hosts: %w", err)
	}
	for _, tn := range tenants {
		hosts = append(hosts, tn.Domains...)
	}
	hosts = append(hosts, s.SelfSignedHosts()...)
	auth, err := selfsigned.New(selfsigned.Config{
		Hosts: hosts,
		Allow: func(ctx context.Context, host string) (bool, error) { return knownTenantHost(ctx, st.Tenants(), host) },
	})
	if err != nil {
		return nil, fmt.Errorf("app: self-signed TLS: %w", err)
	}
	if s.TLSSelfSignedCAFile != "" {
		if err := auth.WriteCAFile(s.TLSSelfSignedCAFile); err != nil {
			return nil, fmt.Errorf("app: %w", err)
		}
	}
	log.Info("self-signed TLS CA generated", "sha256_fingerprint", auth.Fingerprint(), "ca_file", s.TLSSelfSignedCAFile)
	return auth, nil
}

// knownTenantHost reports whether host (a TLS server name, so portless) is
// a registered tenant domain, with or without a port.
func knownTenantHost(ctx context.Context, tenants store.Tenants, host string) (bool, error) {
	if _, err := tenants.GetByDomain(ctx, host); err == nil {
		return true, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	all, err := tenants.List(ctx)
	if err != nil {
		return false, err
	}
	for _, tn := range all {
		for _, d := range tn.Domains {
			if h, _, err := net.SplitHostPort(d); err == nil && strings.EqualFold(h, host) {
				return true, nil
			}
		}
	}
	return false, nil
}

// orgDomainResolver is the bounded resolver My Organization domain
// verification uses (LR42b-16): server.custom_domains.dns_resolver, else
// the system resolver; nil when neither is usable.
func orgDomainResolver(cfg *config.Config, log *slog.Logger) myorg.TXTResolver {
	resolver := cfg.Server.CustomDomains.DNSResolver
	if resolver == "" {
		var err error
		if resolver, err = customdomain.SystemResolver(); err != nil {
			log.Warn("My Organization domain verification is unavailable: no DNS resolver; set server.custom_domains.dns_resolver", "err", err)
			return nil
		}
	}
	return &customdomain.BoundedResolver{Server: resolver}
}

// domainService builds the custom domain service: API operations, proxy
// admission and ownership proof. Managed domains need ACME; self-managed
// ones need origin TLS (the ACME manager's coverage, or a static certificate
// covering the origin namespace). Without a usable resolver the API is off.
func domainService(cfg *config.Config, st store.Store, m *certificates.Manager, systemHost string, log *slog.Logger) (*customdomain.Service, error) {
	resolver := cfg.Server.CustomDomains.DNSResolver
	if resolver == "" {
		var err error
		if resolver, err = customdomain.SystemResolver(); err != nil {
			if m != nil {
				return nil, fmt.Errorf("app: set server.custom_domains.dns_resolver: %w", err)
			}
			log.Warn("custom domains are unavailable: no DNS resolver; set server.custom_domains.dns_resolver", "err", err)
			return nil, nil
		}
	}
	proxies, err := cfg.Server.TrustedProxies()
	if err != nil {
		return nil, err
	}
	origin := cfg.Server.OriginDomain()
	originTLS := false
	switch {
	case origin == "":
	case m != nil:
		originTLS = m.CoversOrigin(origin)
	case cfg.Server.TLSCertFile != "":
		originTLS = staticCovers(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile, "cd-0."+origin)
	}
	return customdomain.NewService(st, &customdomain.BoundedResolver{Server: resolver}, customdomain.ServiceConfig{
		BaseDomain: cfg.Server.BaseDomain, SystemHost: systemHost, OriginDomain: origin,
		ManagedEnabled: m != nil, OriginTLSReady: originTLS,
		Proxy: customdomain.ProxyPolicy{Trusted: proxies, LegacyTrust: cfg.Server.TrustProxyHeaders},
	}, time.Now, rand.Reader), nil
}

// staticCovers reports whether the static certificate serves host.
func staticCovers(certFile, keyFile, host string) bool {
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil || len(c.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	return err == nil && leaf.VerifyHostname(host) == nil
}

// certificateWorker builds the ACME worker when ACME is on; it re-proves
// ownership through the domain service.
func certificateWorker(cfg *config.Config, m *certificates.Manager, domains *customdomain.Service) (*certificates.Worker, error) {
	if m == nil {
		return nil, nil
	}
	resolver := cfg.Server.CustomDomains.DNSResolver
	if resolver == "" {
		var err error
		if resolver, err = customdomain.SystemResolver(); err != nil {
			return nil, fmt.Errorf("app: set server.custom_domains.dns_resolver: %w", err)
		}
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	a := cfg.Server.ACME
	if a.CABundleFile != "" {
		b, err := os.ReadFile(a.CABundleFile)
		if err != nil || !roots.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("app: server.acme.ca_bundle_file %q has no usable certificates", a.CABundleFile)
		}
	}
	var hosted *certificates.HostedConfig
	if w := a.HostedWildcard; w.Enabled {
		provider, err := deploymentDNSProvider(w)
		if err != nil {
			return nil, err
		}
		hosted = &certificates.HostedConfig{
			BaseDomain: cfg.Server.BaseDomain, Zone: w.Zone, DelegationZone: w.DelegationZone,
			Provider: &certificates.ProviderAdapter{Provider: provider},
			Resolver: &customdomain.BoundedResolver{Server: resolver},
		}
	}
	host, _ := os.Hostname()
	owner := host + "-" + secrets.RandomString(8)
	worker := certificates.NewWorker(m, certificates.NewACMECA(a.DirectoryURL, roots), domains, certificates.WorkerConfig{
		Owner: owner, Email: a.Email, Challenge: a.Challenge, Roots: roots, Workers: a.Workers, Hosted: hosted,
	})
	return worker, nil
}

// Serve listens until ctx is cancelled, then shuts down gracefully.
func (a *App) Serve(ctx context.Context) error {
	srv := a.httpServer()
	if a.updates != nil {
		a.updates.Start(ctx)
	}
	if a.logs != nil {
		writerCtx, stopWriter := context.WithCancel(context.Background())
		go a.logs.Run(writerCtx)
		defer func() {
			stopWriter()
			flush, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := a.logs.Flush(flush); err != nil {
				a.log.Warn("tenant log shutdown flush failed")
			}
		}()
	}
	if a.logStreams != nil {
		streamCtx, stopStreams := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); a.logStreams.Run(streamCtx) }()
		defer func() { stopStreams(); <-done }()
	}
	if a.logPurge != nil {
		purgeCtx, stopPurge := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); a.logPurge.Run(purgeCtx) }()
		defer func() { stopPurge(); <-done }()
	}
	if a.eventStreams != nil {
		streamCtx, stopStreams := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); a.eventStreams.Run(streamCtx) }()
		defer func() { stopStreams(); <-done }()
	}
	if a.eventPurge != nil {
		purgeCtx, stopPurge := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); a.eventPurge.Run(purgeCtx) }()
		defer func() { stopPurge(); <-done }()
	}
	useTLS := a.cfg.Server.TLSCertFile != "" || a.tls != nil || a.selfSigned != nil
	errc := make(chan error, 1)
	go func() {
		if a.tls != nil {
			srv.TLSConfig, _ = a.tls.TLSConfig()
			errc <- srv.ListenAndServeTLS("", "")
		} else if a.selfSigned != nil {
			srv.TLSConfig = a.selfSigned.TLSConfig()
			errc <- srv.ListenAndServeTLS("", "")
		} else if useTLS {
			errc <- srv.ListenAndServeTLS(a.cfg.Server.TLSCertFile, a.cfg.Server.TLSKeyFile)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	a.log.Info("listening", "addr", a.cfg.Server.Listen, "tls", useTLS)
	if a.tls != nil && a.cfg.Server.ACME.HTTPListen != "" {
		// HTTP-01 challenges and HTTPS redirects for registered hosts only.
		challenges := &http.Server{
			Addr: a.cfg.Server.ACME.HTTPListen, Handler: a.tls.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		}
		go func() {
			if err := challenges.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				select {
				case errc <- fmt.Errorf("app: challenge listener: %w", err):
				default: // the main listener already failed
				}
			}
		}()
		defer func() {
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = challenges.Shutdown(sctx)
		}()
		a.log.Info("listening for ACME HTTP-01", "addr", a.cfg.Server.ACME.HTTPListen)
	}
	if a.domains != nil {
		proofCtx, stopProof := context.WithCancel(ctx)
		proofDone := make(chan struct{})
		go func() { defer close(proofDone); a.domainProofLoop(proofCtx, 30*time.Second) }()
		defer func() {
			stopProof()
			select {
			case <-proofDone:
			case <-time.After(10 * time.Second):
				a.log.Warn("domain proof worker did not stop within 10s")
			}
		}()
	}
	if a.acme != nil {
		acmeCtx, stopACME := context.WithCancel(ctx)
		acmeDone := make(chan struct{})
		go func() { defer close(acmeDone); a.acme.Run(acmeCtx) }()
		defer func() {
			stopACME()
			select {
			case <-acmeDone:
			case <-time.After(10 * time.Second):
				a.log.Warn("certificate worker did not stop within 10s; its leases expire on their own")
			}
		}()
	}
	go a.sweepLoop(ctx, sweepInterval)
	go a.aclSummary.Run(ctx)
	if a.builds != nil {
		// Pre-extract deployed Action builds in the background.
		go func() {
			if err := a.builds.Prewarm(ctx); err != nil && ctx.Err() == nil {
				a.log.Warn("actions: pre-extracting deployed builds failed", "err", err)
			}
		}()
	}
	if a.dirSync != nil {
		syncCtx, stopSync := context.WithCancel(ctx)
		syncDone := make(chan struct{})
		go func() { defer close(syncDone); a.dirSync.Run(syncCtx) }()
		defer func() { stopSync(); <-syncDone }()
	}
	if a.actionJobs != nil {
		workerCtx, stopWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() { defer close(workerDone); a.actionJobs.Run(workerCtx) }()
		defer func() { stopWorker(); <-workerDone }()
	}
	if a.jobs != nil && a.jobs.Workers > 0 {
		// Workers stop with Serve, which waits a little for the job they
		// are on before the caller closes the store.
		jobsCtx, stopJobs := context.WithCancel(ctx)
		jobsDone := make(chan struct{})
		go func() { defer close(jobsDone); a.jobs.Run(jobsCtx) }()
		defer func() {
			stopJobs()
			select {
			case <-jobsDone:
			case <-time.After(10 * time.Second):
				a.log.Warn("job workers did not stop within 10s; a job may be left to its lease")
			}
		}()
	}

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		a.log.Info("shutting down")
		return srv.Shutdown(shutdownCtx)
	}
}

// Close stops Actions builds and runners and the custom database runner and closes the
// store.
func (a *App) Close() error {
	if a.builds != nil {
		a.builds.Close()
	}
	var errRunner error
	if a.actions != nil {
		errRunner = a.actions.Close()
	}
	if a.runner != nil {
		errRunner = errors.Join(errRunner, a.runner.Close())
	}
	if a.profiles != nil {
		_ = a.profiles.Close()
	}
	var errBreach error
	if a.breachFile != nil {
		errBreach = a.breachFile.Close()
	}
	var errLogs error
	if a.logs != nil {
		flush, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		errLogs = a.logs.Flush(flush)
		cancel()
	}
	return errors.Join(errRunner, errBreach, errLogs, a.store.Close())
}

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

// Proof retries and ownership-loss checks run independently of issuance;
// customer-proxy domains need the same lifecycle even with ACME disabled.
func (a *App) domainProofLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := a.domains.CheckDue(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("domain ownership checks failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// registerSeedCIMD registers the seed's cimd_clients (Plan 41b) as an
// administrator would. A document that cannot be fetched or is invalid
// only logs a warning: the deployment starts without that client.
func registerSeedCIMD(ctx context.Context, st store.Store, reg *cimd.Registrar, byTenant map[string][]string, log *slog.Logger) {
	for name, urls := range byTenant {
		tn, err := st.Tenants().GetByName(ctx, name)
		if err != nil {
			log.Warn("seed CIMD clients skipped: tenant not found", "tenant", name)
			continue
		}
		for _, url := range urls {
			out, err := reg.Register(ctx, tn, url, store.ExternalCreatedByAdmin, nil)
			if err != nil {
				log.Warn("seed CIMD client not registered", "tenant", name, "url", url, "reason", err)
				continue
			}
			log.Info("seed CIMD client registered", "tenant", name, "url", url, "client_id", out.Client.ClientID)
		}
	}
}
