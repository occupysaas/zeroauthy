// Package memory is an in-memory store.Store for tests and demos. All data
// is lost when the process exits.
package memory

import (
	"context"
	"sync"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/orgrules"
	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/protectionstate"
)

// key addresses a tenant-scoped entity.
type key struct{ tenant, id string }

// Store is safe for concurrent use. One RWMutex guards all maps, so
// multi-entity operations such as key rotation are trivially atomic. A
// transaction body gets a view of the same state with tx set.
type Store struct {
	*state
	// tx marks a transaction's view: its reads and writes already hold txMu.
	tx            bool
	checkedLeases map[string]store.TLSLease
}

// state is the data of a Store and its locks. txMu isolates transactions from
// ordinary reads and writes, so uncommitted state is never externally visible
// and rollback never undoes a write that is not its own. Ordinary readers share
// txMu's read lock and mu's read lock, so independent reads can run together.
type state struct {
	connectionKeys         map[key]*store.ConnectionKey
	directory              *directoryState // Plan 37c
	selfService            *selfServiceState
	guardian               map[string]*store.GuardianSettings
	authenticators         map[key]*store.Authenticator
	mfaTokens              map[key]*store.MFAToken
	challenges             map[key]*store.MFAChallenge
	tickets                map[key]*store.EnrollmentTicket
	browsers               map[key]*store.MFABrowser
	phoneBackoff           map[key]*store.PhoneBackoff
	phoneProviders         map[key]*store.PhoneProvider
	phoneTemplates         map[key]*store.PhoneTemplate
	webauthnSnoozes        map[key]*store.WebAuthnSnooze
	passwordlessCodes      map[key]*store.PasswordlessCode
	tenantEvents           map[string]*eventRing
	eventStreams           map[key]*store.EventStream
	eventDeliveries        map[deliveryKey]*store.EventDelivery
	eventSeq               int64
	logEvents              map[string]*logRing
	logStreams             map[key]*store.LogStream
	logStats               map[key]*store.DailyStat
	refreshSeen            map[refreshKey]bool
	logSeq                 int64
	roles                  map[key]*store.Role
	orgInvitations         map[orgIIKey]*store.OrganizationInvitation
	orgReceipts            map[key]*store.InvitationReceipt
	orgClients             map[orgIIKey]*store.OrganizationClient
	orgGrants              map[orgIIKey]bool
	orgDomains             map[orgIIKey]*store.OrganizationDiscoveryDomain
	orgs                   map[key]*store.Organization
	orgConns               map[orgConnKey]*store.OrganizationConnection
	orgMembers             map[orgMemberKey]bool
	orgMemberRoles         map[orgRoleKey]bool
	orgLimits              store.OrgLimits
	modules                map[key]*store.ActionModule
	moduleVersions         map[key]*store.ActionModuleVersion
	actionJobs             map[key]*store.ActionJob
	actions                map[key]*store.Action
	actionVersions         map[key]*store.ActionVersion
	builds                 map[key]*store.Build
	artifacts              map[key][]byte
	bindingSets            map[key]bool            // durable per-trigger initialization, including empty lists
	bindings               map[key][]store.Binding // key: tenant, trigger
	executions             map[key]*store.Execution
	continues              map[key]*store.ContinueState
	rolePermissions        map[permissionEdge]bool
	userPermissions        map[permissionEdge]bool
	roleMembers            map[memberEdge]bool
	now                    func() time.Time
	customDomains          map[key]*store.CustomDomain
	hostBindings           map[string]*store.HostBinding
	domainDefaults         map[string]string
	domainAttempts         map[key]time.Time
	tenantAttempts         map[string][]time.Time
	tlsAssets              map[string]*store.TLSAsset
	tlsLeases              map[string]*store.TLSLease
	protection             map[string]*protectionstate.State
	proofs                 map[string]time.Time
	txMu                   sync.RWMutex
	mu                     sync.RWMutex
	refreshOrder           map[key]uint64
	refreshFamilyAliases   map[key]string // retired family ID to its current conversion descendant
	refreshSequence        uint64
	dpopProofs             replayIndex
	quotaCounters          map[quotaKey]quotaCounter
	tenants                map[string]*store.Tenant               // by ID
	clients                map[key]*store.Client                  // by (tenant, client ID)
	resourceServers        map[key]*store.ResourceServer          // by (tenant, ID)
	clientGrants           map[key]*store.ClientGrant             // by (tenant, ID)
	userGrants             map[key]*store.UserGrant               // by (tenant, ID)
	signingKeys            map[key]*store.SigningKey              // by (tenant, KID)
	customSigningKeys      map[string]*store.CustomSigningKeySet  // by tenant
	connections            map[key]*store.Connection              // by (tenant, ID)
	passwordHistories      map[key][][]byte                       // by (tenant, UserID), oldest first
	users                  map[key]*store.User                    // by (tenant, UserID)
	sessions               map[key]*store.LoginSession            // by (tenant, ID)
	transactions           map[key]*store.AuthTransaction         // by (tenant, ID)
	authCodes              map[key]*store.AuthCode                // by (tenant, CodeHash)
	pushedAuthRequests     map[key]*store.PushedAuthRequest       // by (tenant, IDHash)
	deviceCodes            map[key]*store.DeviceCode              // by (tenant, DeviceCodeHash)
	refreshTokens          map[key]*store.RefreshToken            // by (tenant, ID)
	resetTickets           map[key]*store.PasswordResetTicket     // by (tenant, ID)
	verifyTickets          map[key]*store.EmailVerificationTicket // by (tenant, ID)
	operators              map[key]*store.Operator                // by (tenant, UserID)
	jobs                   map[key]*store.Job                     // by (tenant, ID)
	jobErrors              map[key][]store.JobError               // by (tenant, job ID), by Index
	jobFiles               map[key]jobFile                        // by (tenant, job ID)
	hostedLogins           map[string]*store.HostedLoginConfig
	emailProviders         map[string]*store.EmailProvider
	emailProviderRevisions map[string]int64
	emailTemplates         map[key]*store.EmailTemplate
	emailNotifications     map[emailClaimKey]store.EmailNotification
	fedAttempts            map[key]*store.FederationAttempt // by (tenant, StateHash)
	fedIdentities          map[fedKey]string                // owner UserID
	fedTokens              map[fedKey][]byte                // sealed token records
	credentials            map[key]*store.ClientCredential  // by (tenant, ID)
	globalRevocationJTIs   map[key]time.Time
	samlAssertions         map[key]time.Time
	adProvisionings        map[key]*store.ADProvisioning      // by (tenant, connection)
	adSessions             map[key]*store.ADHubSession        // by (tenant, connection\x00session)
	myOrgConfigs           map[key]*store.MyOrgClientConfig   // by (tenant, client)
	cibaRequests           map[key]*store.CIBARequest         // by (tenant, IDHash)
	forms                  map[key]*store.Form                // Plan 38b
	flows                  map[key]*store.Flow                // Plan 38b
	flowVault              map[key]*store.FlowVaultConnection // Plan 38b
	flowExecutions         map[key]*store.FlowExecution       // Plan 38b, by (tenant, ID)
	connectedAccounts      map[key]*store.ConnectedAccount    // by (tenant, ID)
	deviceCredentials      map[key]*store.DeviceCredential
	hierarchyKeys          map[key]*store.HierarchyKey
	connectionIcons        map[iconKey]*store.ConnectionIcon
	promptRenderings       map[renderingKey]*store.PromptRendering
	networkACLs            map[key]*store.NetworkACL           // Plan 38c, by (tenant, ID)
	networkACLRevisions    map[string]int64                    // Plan 38c, by tenant
	clientRevisions        map[string]int64                    // Plan 45c, by tenant
	connectSessions        map[key]*store.ConnectSession       // by (tenant, SessionHash)
	myOrgRoles             map[key]bool                        // visible roles by (tenant, role)
	myOrgClaims            map[orgIIKey]time.Time              // domain claim times by (tenant, organization, domain)
	assertionJTIs          map[key]time.Time                   // by (tenant, client\x00sha256(jti)); expiry
	exchangeProfiles       map[key]*store.TokenExchangeProfile // by (tenant, ID)
}

// NewWithClock returns an empty store whose storage time (attempt budgets,
// due lists and lease expiry) comes from now, for deterministic tests.
func NewWithClock(now func() time.Time) *Store {
	s := New()
	s.now = now
	return s
}

// New returns an empty store.
func New() *Store {
	return &Store{state: &state{
		guardian: map[string]*store.GuardianSettings{}, authenticators: map[key]*store.Authenticator{}, mfaTokens: map[key]*store.MFAToken{}, challenges: map[key]*store.MFAChallenge{}, tickets: map[key]*store.EnrollmentTicket{}, browsers: map[key]*store.MFABrowser{},
		phoneBackoff: map[key]*store.PhoneBackoff{}, phoneProviders: map[key]*store.PhoneProvider{}, phoneTemplates: map[key]*store.PhoneTemplate{}, passwordlessCodes: map[key]*store.PasswordlessCode{}, webauthnSnoozes: map[key]*store.WebAuthnSnooze{},
		tenantEvents: map[string]*eventRing{}, eventStreams: map[key]*store.EventStream{}, eventDeliveries: map[deliveryKey]*store.EventDelivery{},
		logEvents: map[string]*logRing{}, logStreams: map[key]*store.LogStream{}, logStats: map[key]*store.DailyStat{}, refreshSeen: map[refreshKey]bool{},
		modules: map[key]*store.ActionModule{}, moduleVersions: map[key]*store.ActionModuleVersion{}, actionJobs: map[key]*store.ActionJob{},
		actions: map[key]*store.Action{}, actionVersions: map[key]*store.ActionVersion{}, builds: map[key]*store.Build{},
		bindingSets: map[key]bool{}, artifacts: map[key][]byte{}, bindings: map[key][]store.Binding{}, executions: map[key]*store.Execution{}, continues: map[key]*store.ContinueState{},
		orgInvitations: map[orgIIKey]*store.OrganizationInvitation{}, orgReceipts: map[key]*store.InvitationReceipt{}, orgClients: map[orgIIKey]*store.OrganizationClient{}, orgGrants: map[orgIIKey]bool{}, orgDomains: map[orgIIKey]*store.OrganizationDiscoveryDomain{},
		orgs: map[key]*store.Organization{}, orgConns: map[orgConnKey]*store.OrganizationConnection{}, orgMembers: map[orgMemberKey]bool{}, orgMemberRoles: map[orgRoleKey]bool{}, orgLimits: orgrules.Limits(),
		roles: map[key]*store.Role{}, rolePermissions: map[permissionEdge]bool{}, userPermissions: map[permissionEdge]bool{}, roleMembers: map[memberEdge]bool{},
		now:            time.Now,
		customDomains:  map[key]*store.CustomDomain{},
		hostBindings:   map[string]*store.HostBinding{},
		domainDefaults: map[string]string{},
		domainAttempts: map[key]time.Time{},
		tenantAttempts: map[string][]time.Time{},
		tlsAssets:      map[string]*store.TLSAsset{},
		tlsLeases:      map[string]*store.TLSLease{},
		protection:     map[string]*protectionstate.State{}, proofs: map[string]time.Time{},
		tenants:                map[string]*store.Tenant{},
		clients:                map[key]*store.Client{},
		resourceServers:        map[key]*store.ResourceServer{},
		clientGrants:           map[key]*store.ClientGrant{},
		userGrants:             map[key]*store.UserGrant{},
		signingKeys:            map[key]*store.SigningKey{},
		customSigningKeys:      map[string]*store.CustomSigningKeySet{},
		connections:            map[key]*store.Connection{},
		connectionKeys:         map[key]*store.ConnectionKey{},
		directory:              newDirectoryState(),
		selfService:            newSelfServiceState(),
		passwordHistories:      map[key][][]byte{},
		users:                  map[key]*store.User{},
		sessions:               map[key]*store.LoginSession{},
		transactions:           map[key]*store.AuthTransaction{},
		authCodes:              map[key]*store.AuthCode{},
		pushedAuthRequests:     map[key]*store.PushedAuthRequest{},
		credentials:            map[key]*store.ClientCredential{},
		assertionJTIs:          map[key]time.Time{},
		globalRevocationJTIs:   map[key]time.Time{},
		samlAssertions:         map[key]time.Time{},
		adProvisionings:        map[key]*store.ADProvisioning{},
		adSessions:             map[key]*store.ADHubSession{},
		myOrgClaims:            map[orgIIKey]time.Time{},
		myOrgConfigs:           map[key]*store.MyOrgClientConfig{},
		cibaRequests:           map[key]*store.CIBARequest{},
		forms:                  map[key]*store.Form{},
		flows:                  map[key]*store.Flow{},
		flowVault:              map[key]*store.FlowVaultConnection{},
		flowExecutions:         map[key]*store.FlowExecution{},
		connectedAccounts:      map[key]*store.ConnectedAccount{},
		deviceCredentials:      map[key]*store.DeviceCredential{},
		hierarchyKeys:          map[key]*store.HierarchyKey{},
		connectionIcons:        map[iconKey]*store.ConnectionIcon{},
		promptRenderings:       map[renderingKey]*store.PromptRendering{},
		networkACLs:            map[key]*store.NetworkACL{},
		networkACLRevisions:    map[string]int64{},
		clientRevisions:        map[string]int64{},
		connectSessions:        map[key]*store.ConnectSession{},
		myOrgRoles:             map[key]bool{},
		exchangeProfiles:       map[key]*store.TokenExchangeProfile{},
		deviceCodes:            map[key]*store.DeviceCode{},
		refreshOrder:           map[key]uint64{},
		refreshFamilyAliases:   map[key]string{},
		dpopProofs:             replayIndex{positions: map[dpopKey]int{}},
		quotaCounters:          map[quotaKey]quotaCounter{},
		refreshTokens:          map[key]*store.RefreshToken{},
		resetTickets:           map[key]*store.PasswordResetTicket{},
		verifyTickets:          map[key]*store.EmailVerificationTicket{},
		operators:              map[key]*store.Operator{},
		jobs:                   map[key]*store.Job{},
		jobErrors:              map[key][]store.JobError{},
		jobFiles:               map[key]jobFile{},
		hostedLogins:           map[string]*store.HostedLoginConfig{},
		emailProviders:         map[string]*store.EmailProvider{},
		emailProviderRevisions: map[string]int64{},
		emailTemplates:         map[key]*store.EmailTemplate{},
		emailNotifications:     map[emailClaimKey]store.EmailNotification{},
		fedAttempts:            map[key]*store.FederationAttempt{},
		fedIdentities:          map[fedKey]string{},
		fedTokens:              map[fedKey][]byte{},
	}}
}

// lock takes the write lock. Outside a transaction it first takes txMu,
// so the write waits for a running transaction and is not lost when that
// transaction restores its snapshot.
func (s *Store) lock() {
	if !s.tx {
		s.txMu.Lock()
	}
	s.mu.Lock()
}

func (s *Store) unlock() {
	s.mu.Unlock()
	if !s.tx {
		s.txMu.Unlock()
	}
}

// readLock waits for any external transaction before accessing shared maps.
// Transaction-local reads skip the gate already held by their WithTx caller.
// Lock ordering matches writes: txMu before mu, release in reverse order.
func (s *Store) readLock() {
	if !s.tx {
		s.txMu.RLock()
	}
	s.mu.RLock()
}

func (s *Store) readUnlock() {
	s.mu.RUnlock()
	if !s.tx {
		s.txMu.RUnlock()
	}
}

func (s *Store) Tenants() store.Tenants                           { return tenants{s} }
func (s *Store) Clients() store.Clients                           { return clients{s} }
func (s *Store) ResourceServers() store.ResourceServers           { return resourceServers{s} }
func (s *Store) ClientGrants() store.ClientGrants                 { return clientGrants{s} }
func (s *Store) UserGrants() store.UserGrants                     { return userGrants{s} }
func (s *Store) SigningKeys() store.SigningKeys                   { return signingKeys{s} }
func (s *Store) Connections() store.Connections                   { return connections{s} }
func (s *Store) PasswordHistories() store.PasswordHistories       { return passwordHistories{s} }
func (s *Store) Users() store.Users                               { return users{s} }
func (s *Store) Sessions() store.Sessions                         { return sessions{s} }
func (s *Store) AuthTransactions() store.AuthTransactions         { return authTransactions{s} }
func (s *Store) AuthCodes() store.AuthCodes                       { return authCodes{s} }
func (s *Store) ClientCredentials() store.ClientCredentials       { return clientCredentials{s} }
func (s *Store) PushedAuthRequests() store.PushedAuthRequests     { return pushedAuthRequests{s} }
func (s *Store) DeviceCodes() store.DeviceCodes                   { return deviceCodes{s} }
func (s *Store) RefreshTokens() store.RefreshTokens               { return refreshTokens{s} }
func (s *Store) PasswordResetTickets() store.PasswordResetTickets { return resetTickets{s} }
func (s *Store) EmailVerificationTickets() store.EmailVerificationTickets {
	return verifyTickets{s}
}
func (s *Store) Operators() store.Operators                   { return operators{s} }
func (s *Store) Jobs() store.Jobs                             { return jobs{s} }
func (s *Store) EmailProviders() store.EmailProviders         { return emailProviders{s} }
func (s *Store) EmailTemplates() store.EmailTemplates         { return emailTemplates{s} }
func (s *Store) EmailNotifications() store.EmailNotifications { return emailNotifications{s} }
func (s *Store) Ping(context.Context) error                   { return nil }
func (s *Store) Close() error                                 { return nil }

var _ store.Store = (*Store)(nil)
