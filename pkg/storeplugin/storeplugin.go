// Package storeplugin is the SDK for zeroauthy storage plugins: separate
// executables that store zeroauthy's data and talk to it over gRPC
// (hashicorp/go-plugin). A plugin's main calls Serve with its store.Store;
// zeroauthy starts it from a plugin:///path DSN. Run pkg/storetest against
// Open(path) to check a plugin before shipping it.
//
// Notes for plugin authors:
//
//   - Implement CustomDomains and TLSAssets, including transactional host
//     ownership, CAS revisions and lease fencing through actual commit. Persist
//     Tenant.CanonicalHost and Origin on all eight grant/session/ticket models.
//     CustomDomainsSupported probes both repositories with read-only bounded
//     calls in the addressed transaction. Missing new RPCs fail with the exact
//     repository-unavailable error; never return fake empty registry data.
//     TLSAsset.Ciphertext is opaque sealed material, never plaintext private keys.
//     Persist and echo TLSPublicData.RetryAttempts/RetryNext/RetryErrorClass
//     for retry assets; older plugins that drop these fields fail closed.
//     Retry reservations and their lease checks commit atomically before I/O.
//   - Implement Protection atomically in the shared backing store, including
//     transaction views. New hosts fail closed with a plugin-too-old diagnostic
//     if any protection RPC is missing; there is no local counter fallback.
//   - Implement the extended SigningKeys lifecycle and CustomSigningKeys in
//     the shared backing store, including transaction views and tenant deletion.
//     Plugins missing any new signing-key RPC fail closed with an upgrade error;
//     rotation never falls back to the legacy result-less RPC.
//   - Actions capability 3 includes modules, immutable Action/module pins, durable
//     transactional jobs, reset-ticket challenge outcomes and LastPasswordReset.
//     Older plugins are refused at startup; rebuild against the current SDK.
//   - WebAuthn (capability webauthn.v1, Plan 33b) carries passkeys, ceremony
//     snoozes and the session, client and tenant fields. Without it the host
//     keeps passkeys stored-only and drops those fields on write.
//   - ClientCredentials (capability client_credentials.v1, Plan 35) carries
//     client public keys, assertion jti replay rows and token exchange
//     profiles, plus the client private_key_jwt, signed-request and token
//     exchange fields, the API signing secret and the pushed-request signed
//     flag. Without it the host drops those fields on write and answers the
//     new Management API writes with 501.
//   - Keep main to a single call, storeplugin.Serve(yourStore).
//   - Stdout carries the go-plugin handshake, so write logs to stderr only.
//     Lines on stderr that start with "[ERROR] " reach the host's log.
//   - Running the binary by hand just prints go-plugin's message that it is
//     a plugin and exits.
//   - If a wrapper script starts the real binary, use exec so no extra
//     process sits in between, and never fork children that inherit stdio:
//     stopping the plugin waits for every holder of its pipes.
//   - Log levels: the host shows plugin stderr lines that start with
//     "[WARN] " or "[ERROR] "; unprefixed lines are logged at debug level,
//     which the host's default level hides.
//   - Configuration comes through the plugin's arguments (the arg values of
//     the plugin:// DSN). The host removes every ZEROAUTHY_* variable from
//     the environment it hands the plugin, so zeroauthy's own secrets (the
//     master key, the storage DSN) never reach it; other variables such as
//     PATH, HOME and PG* are kept.
//   - Host death: the plugin polls its parent process and exits within
//     about a second after the host dies (go-plugin has no such check), so
//     a crashed host does not leave plugins behind. Open transactions are
//     abandoned, as below.
//   - Do not count on cleanup at exit. The process may be killed, and open
//     transactions are simply abandoned; a database rolls them back when
//     the connection drops.
package storeplugin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/zeroauthy/zeroauthy/internal/store/grpcstore"
	"github.com/zeroauthy/zeroauthy/pkg/store"
	storev1 "github.com/zeroauthy/zeroauthy/proto/store/v1"
)

// Handshake must match between zeroauthy and the plugin.
var Handshake = plugin.HandshakeConfig{
	ProtocolVersion:  1,
	MagicCookieKey:   "ZEROAUTHY_STORE_PLUGIN",
	MagicCookieValue: "5b0f7c1e-store-v1",
}

const pluginName = "store"

// StartTimeout bounds how long Open waits for the plugin's handshake.
const StartTimeout = 10 * time.Second

type grpcPlugin struct {
	plugin.NetRPCUnsupportedPlugin
	impl store.Store
}

func registerStore(s *grpc.Server, gs *grpcstore.Server) {
	storev1.RegisterStoreServiceServer(s, gs)
}

func (p *grpcPlugin) GRPCServer(_ *plugin.GRPCBroker, s *grpc.Server) error {
	registerStore(s, grpcstore.NewServer(p.impl))
	return nil
}

func (p *grpcPlugin) GRPCClient(_ context.Context, _ *plugin.GRPCBroker, conn *grpc.ClientConn) (any, error) {
	return conn, nil
}

// recoverPanics turns a panic in one request handler into an Internal
// status so the plugin process keeps serving.
func recoverPanics(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (resp any, err error) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] storage plugin: panic in %s: %v\n", info.FullMethod, r)
			resp, err = nil, status.Error(codes.Internal, "plugin handler panicked")
		}
	}()
	return h(ctx, req)
}

func serverOptions() []grpc.ServerOption {
	return []grpc.ServerOption{grpc.ChainUnaryInterceptor(recoverPanics)}
}

// parentPollInterval is how often a plugin checks that its host still lives.
const parentPollInterval = time.Second

// exitWithParent exits the process once the host that started it is gone:
// the plugin is then re-parented, so its parent pid changes.
func exitWithParent() {
	ppid := os.Getppid()
	for range time.Tick(parentPollInterval) {
		if os.Getppid() != ppid {
			fmt.Fprintln(os.Stderr, "[WARN] storage plugin: host process is gone; exiting")
			os.Exit(1)
		}
	}
}

// Serve runs s as a zeroauthy storage plugin. It does not return. The
// process exits on its own when the host dies.
func Serve(s store.Store) {
	if os.Getenv(Handshake.MagicCookieKey) == Handshake.MagicCookieValue {
		go exitWithParent()
	}
	plugin.Serve(&plugin.ServeConfig{
		HandshakeConfig: Handshake,
		Plugins:         plugin.PluginSet{pluginName: &grpcPlugin{impl: s}},
		GRPCServer: func(opts []grpc.ServerOption) *grpc.Server {
			return plugin.DefaultGRPCServer(append(opts, serverOptions()...))
		},
	})
}

// Open starts the plugin at path (absolute) with args and returns a
// store.Store backed by it. Closing the store stops the plugin.
// Errors never include args, which may carry secrets.
func Open(ctx context.Context, path string, args ...string) (store.Store, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("storage plugin: the binary path must be absolute")
	}
	if fi, err := os.Stat(path); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
		return nil, errors.New("storage plugin: the binary does not exist or is not executable")
	}
	// client.Kill blocks while a start is in flight, so cancelling ctx
	// kills the process through this context instead; it lives as long as
	// the plugin does and is cancelled when the store is closed.
	procCtx, stop := context.WithCancel(context.Background())
	cmd := exec.CommandContext(procCtx, path, args...)
	// The plugin gets its configuration from args; zeroauthy's own
	// variables (master key, storage DSN) stay with the host.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "ZEROAUTHY_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	client := plugin.NewClient(&plugin.ClientConfig{
		HandshakeConfig:  Handshake,
		Plugins:          plugin.PluginSet{pluginName: &grpcPlugin{}},
		Cmd:              cmd,
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
		AutoMTLS:         true,
		SkipHostEnv:      true,
		StartTimeout:     StartTimeout,
		// The plugin's stderr reaches the host log scrubbed, capped and
		// rate-limited (Plan 45a §7.3).
		Logger: hclog.New(&hclog.LoggerOptions{Name: "storage-plugin", Output: newStderrSink(os.Stderr, time.Now), Level: hclog.Warn}),
	})
	type started struct {
		rpc plugin.ClientProtocol
		err error
	}
	startCh := make(chan started, 1)
	go func() {
		rpc, err := client.Client()
		startCh <- started{rpc, err}
	}()
	var rpc plugin.ClientProtocol
	select {
	case r := <-startCh:
		if r.err != nil {
			stop()
			client.Kill()
			return nil, errors.New("storage plugin: start failed (handshake): " + r.err.Error())
		}
		rpc = r.rpc
	case <-ctx.Done():
		stop()
		<-startCh
		client.Kill()
		return nil, ctx.Err()
	}
	raw, err := rpc.Dispense(pluginName)
	if err != nil {
		stop()
		client.Kill()
		return nil, errors.New("storage plugin: dispense failed: " + err.Error())
	}
	conn := raw.(*grpc.ClientConn)
	st := grpcstore.NewClient(conn, func() error { client.Kill(); stop(); return nil })
	if err := st.Ping(ctx); err != nil {
		client.Kill()
		stop()
		return nil, err
	}
	return &opened{Store: st, client: client}, nil
}

type opened struct {
	store.Store
	client *plugin.Client
}

// KillForTest stops the plugin process behind a store returned by Open,
// including stores behind Unwrap wrappers, without closing the store. It exists
// for crash tests.
func KillForTest(s store.Store) {
	// A bounded traversal also handles accidentally cyclic diagnostic wrappers.
	for depth := 0; depth < 64 && s != nil; depth++ {
		value := reflect.ValueOf(s)
		switch value.Kind() {
		case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
			if value.IsNil() {
				return
			}
		}
		if o, ok := s.(*opened); ok {
			if o.client != nil {
				o.client.Kill()
			}
			return
		}
		wrapper, ok := s.(interface{ Unwrap() store.Store })
		if !ok {
			return
		}
		s = wrapper.Unwrap()
	}
}

// CheckActionsSupport preserves the client's startup admission through the SDK wrapper.
func (o *opened) CheckActionsSupport(ctx context.Context) error {
	return o.Store.(store.ActionsSupporter).CheckActionsSupport(ctx)
}

// CheckOrganizationsSupport preserves the client's capability probe through the SDK wrapper.
func (o *opened) CheckOrganizationsSupport(ctx context.Context) error {
	return o.Store.(store.OrganizationsSupporter).CheckOrganizationsSupport(ctx)
}

// OrganizationsSupported preserves the client's cached capability answer.
func (o *opened) OrganizationsSupported() bool {
	return o.Store.(store.OrganizationsSupporter).OrganizationsSupported()
}

func (o *opened) CheckOrganizationsIISupport(ctx context.Context) error {
	return o.Store.(store.OrganizationsIISupporter).CheckOrganizationsIISupport(ctx)
}
func (o *opened) OrganizationsIISupported() bool {
	return o.Store.(store.OrganizationsIISupporter).OrganizationsIISupported()
}

// CheckWebAuthnSupport preserves the client's webauthn.v1 probe through the SDK wrapper.
func (o *opened) CheckWebAuthnSupport(ctx context.Context) error {
	return o.Store.(store.WebAuthnSupporter).CheckWebAuthnSupport(ctx)
}

// CheckClientCredentialsSupport preserves the client's client_credentials.v1 probe through the SDK wrapper.
func (o *opened) CheckClientCredentialsSupport(ctx context.Context) error {
	return o.Store.(store.ClientCredentialsSupporter).CheckClientCredentialsSupport(ctx)
}

// ClientCredentialsSupported preserves the client's cached client_credentials.v1 answer.
func (o *opened) ClientCredentialsSupported() bool {
	return o.Store.(store.ClientCredentialsSupporter).ClientCredentialsSupported()
}

// WebAuthnSupported preserves the client's cached webauthn.v1 answer.
func (o *opened) WebAuthnSupported() bool {
	return o.Store.(store.WebAuthnSupporter).WebAuthnSupported()
}

func (s *opened) CheckRefreshTokensIISupport(ctx context.Context) error {
	return s.Store.(store.RefreshTokensIISupporter).CheckRefreshTokensIISupport(ctx)
}

// CheckSAMLSupport keeps saml.v1 (Plan 37a) visible through the process
// wrapper; without it, CheckSAMLSupport would treat the wrapper as supporting.
func (o *opened) CheckSAMLSupport(ctx context.Context) error {
	if repo, ok := o.Store.(store.SAMLSupporter); ok {
		return repo.CheckSAMLSupport(ctx)
	}
	return store.ErrSAMLUnavailable
}

// UseSAMLAssertion and PurgeSAMLAssertions keep saml.v1 replay state
// visible through the process wrapper.
func (o *opened) UseSAMLAssertion(ctx context.Context, tid, connection, id string, exp, now time.Time) error {
	if repo, ok := o.Store.(store.SAMLReplayStore); ok {
		return repo.UseSAMLAssertion(ctx, tid, connection, id, exp, now)
	}
	return store.ErrSAMLUnavailable
}
func (o *opened) PurgeSAMLAssertions(ctx context.Context, before time.Time, limit int) (int, error) {
	if repo, ok := o.Store.(store.SAMLReplayStore); ok {
		return repo.PurgeSAMLAssertions(ctx, before, limit)
	}
	return 0, store.ErrSAMLUnavailable
}

// DirectorySupported keeps scim.v1 (Plan 37c) visible through the process
// wrapper: a wrapped store without it is unavailable.
func (o *opened) DirectorySupported() bool {
	if repo, ok := o.Store.(store.DirectorySupporter); ok {
		return repo.DirectorySupported()
	}
	return false
}

// DirectorySyncSupported keeps scim.v1 version 3 (Plan 37c Phase C) visible
// through the process wrapper.
func (o *opened) DirectorySyncSupported() bool {
	if repo, ok := o.Store.(store.DirectorySyncSupporter); ok {
		return repo.DirectorySyncSupported()
	}
	return false
}

// SelfServiceSupported keeps scim.v1 version 2 (Plan 37c Phase B) visible
// through the process wrapper.
func (o *opened) SelfServiceSupported() bool {
	if repo, ok := o.Store.(store.SelfServiceSupporter); ok {
		return repo.SelfServiceSupported()
	}
	return false
}

// CheckCIMDSupport keeps cimd.v1 (Plan 41b) visible through the process
// wrapper; without it, CheckCIMDSupport would treat the wrapper as supporting.
func (o *opened) CheckCIMDSupport(ctx context.Context) error {
	if repo, ok := o.Store.(store.CIMDSupporter); ok {
		return repo.CheckCIMDSupport(ctx)
	}
	return store.ErrCIMDUnavailable
}

// CheckWSFedSupport keeps wsfed.v1 (Plan 37b) visible through the process
// wrapper; without it, CheckWSFedSupport would treat the wrapper as supporting.
func (o *opened) CheckWSFedSupport(ctx context.Context) error {
	if repo, ok := o.Store.(store.WSFedSupporter); ok {
		return repo.CheckWSFedSupport(ctx)
	}
	return store.ErrWSFedUnavailable
}

// Keep oidc_logout.v1 optional interfaces visible through the process wrapper.
func (o *opened) CheckOIDCLogoutSupport(ctx context.Context) error {
	if repo, ok := o.Store.(store.OIDCLogoutSupporter); ok {
		return repo.CheckOIDCLogoutSupport(ctx)
	}
	return store.ErrOIDCLogoutUnavailable
}
func (o *opened) UseGlobalRevocationJTI(ctx context.Context, tid, connection, jti string, exp, now time.Time) error {
	if repo, ok := o.Store.(store.GlobalRevocationStore); ok {
		return repo.UseGlobalRevocationJTI(ctx, tid, connection, jti, exp, now)
	}
	return store.ErrOIDCLogoutUnavailable
}
func (o *opened) PurgeGlobalRevocationJTIs(ctx context.Context, before time.Time, limit int) (int, error) {
	if repo, ok := o.Store.(store.GlobalRevocationStore); ok {
		return repo.PurgeGlobalRevocationJTIs(ctx, before, limit)
	}
	return 0, store.ErrOIDCLogoutUnavailable
}
func (o *opened) FindByFederatedEmail(ctx context.Context, tid, connection, email string) (*store.User, error) {
	if repo, ok := o.Store.(store.GlobalRevocationStore); ok {
		return repo.FindByFederatedEmail(ctx, tid, connection, email)
	}
	return nil, store.ErrOIDCLogoutUnavailable
}
