package memory

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/zeroauthy/zeroauthy/internal/store"
	"github.com/zeroauthy/zeroauthy/internal/store/protectionstate"
)

// WithTx snapshots every map, runs fn, and restores the snapshot unless fn
// returns nil (including when fn panics or calls runtime.Goexit, e.g. via
// t.Fatal). txMu excludes external readers and writers until final lease
// validation and any rollback finish. fn receives a view of the store whose
// reads and writes skip txMu; a nested
// WithTx on it joins the enclosing transaction like a savepoint in the SQL
// drivers: an error or panic from fn undoes fn's writes only, and the
// enclosing transaction continues. fn must use the store it is given for both
// reads and writes: operations through the outer store wait for the transaction
// to end, so calling them synchronously from fn would deadlock.
func (s *Store) WithTx(ctx context.Context, fn func(store.Store) error) error {
	if s.tx {
		return s.savepoint(fn)
	}
	s.txMu.Lock()
	defer s.txMu.Unlock()
	err := s.savepoint(fn)
	if err == nil {
		// Only the outer transaction fixes commit visibility for newly appended events.
		s.mu.Lock()
		now := s.now().UTC()
		for _, ring := range s.logEvents {
			committed := now
			for _, e := range ring.events {
				if !e.pending && e.committed.After(committed) {
					committed = e.committed
				}
			}
			for i := range ring.events {
				if ring.events[i].pending {
					ring.events[i].committed = committed
					ring.events[i].pending = false
				}
			}
		}
		for _, ring := range s.tenantEvents {
			committed := now
			for _, e := range ring.events {
				if !e.pending && e.committed.After(committed) {
					committed = e.committed
				}
			}
			for i := range ring.events {
				if ring.events[i].pending {
					ring.events[i].committed = committed
					ring.events[i].pending = false
				}
			}
		}
		s.mu.Unlock()
	}
	return err
}

// savepoint runs fn against the transaction view and restores the maps it
// changed unless fn returns nil. The caller holds txMu.
func (s *Store) savepoint(fn func(store.Store) error) error {
	snap := s.snapshot()
	ok := false
	defer func() {
		if !ok {
			s.restore(snap)
		}
	}()
	view := &Store{state: s.state, tx: true, checkedLeases: map[string]store.TLSLease{}}
	err := fn(view)
	if err == nil {
		s.mu.Lock()
		for _, l := range view.checkedLeases {
			if !(tlsAssets{view}).valid(l) {
				err = store.ErrConflict
				break
			}
		}
		s.mu.Unlock()
	}
	if err == nil && s.tx {
		for k, l := range view.checkedLeases {
			s.checkedLeases[k] = l
		}
	}
	ok = err == nil
	return err
}

// snapshot deep-copies every map.
func (s *Store) snapshot() *state {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &state{
		guardian: cloneMap(s.guardian, cloneGuardian), authenticators: cloneMap(s.authenticators, cloneAuthenticator), mfaTokens: cloneMap(s.mfaTokens, cloneMFAToken), challenges: cloneMap(s.challenges, cloneChallenge), tickets: cloneMap(s.tickets, cloneValue[store.EnrollmentTicket]), browsers: cloneMap(s.browsers, cloneValue[store.MFABrowser]),
		phoneBackoff: cloneMap(s.phoneBackoff, func(b *store.PhoneBackoff) *store.PhoneBackoff { c := *b; return &c }), phoneProviders: cloneMap(s.phoneProviders, cloneProvider), phoneTemplates: cloneMap(s.phoneTemplates, clonePhoneTemplate), passwordlessCodes: cloneMap(s.passwordlessCodes, clonePasswordlessCode), webauthnSnoozes: cloneMap(s.webauthnSnoozes, cloneSnooze),
		tenantEvents: cloneEventRings(s.tenantEvents), eventStreams: cloneMap(s.eventStreams, cloneEventStream), eventDeliveries: cloneMap(s.eventDeliveries, cloneEventDelivery), eventSeq: s.eventSeq,
		refreshSeen: maps.Clone(s.refreshSeen),
		logEvents:   cloneLogRings(s.logEvents), logStreams: cloneMap(s.logStreams, cloneLogStream), logStats: cloneMap(s.logStats, cloneValue[store.DailyStat]), logSeq: s.logSeq,
		modules: cloneMap(s.modules, cloneModule), moduleVersions: cloneMap(s.moduleVersions, cloneModuleVersion), actionJobs: cloneMap(s.actionJobs, cloneActionJob),
		actions: cloneMap(s.actions, cloneAction), actionVersions: cloneMap(s.actionVersions, cloneActionVersion), builds: cloneMap(s.builds, cloneBuild),
		bindingSets: maps.Clone(s.bindingSets), artifacts: cloneArtifacts(s.artifacts), bindings: cloneBindingLists(s.bindings), executions: cloneMap(s.executions, cloneExecution), continues: cloneMap(s.continues, cloneContinue),
		orgInvitations: cloneMap(s.orgInvitations, cloneOrgInvitation), orgReceipts: cloneMap(s.orgReceipts, cloneValue[store.InvitationReceipt]), orgClients: cloneMap(s.orgClients, cloneValue[store.OrganizationClient]), orgGrants: maps.Clone(s.orgGrants), orgDomains: cloneMap(s.orgDomains, cloneValue[store.OrganizationDiscoveryDomain]),
		orgs: cloneMap(s.orgs, cloneOrg), orgConns: cloneMap(s.orgConns, func(c *store.OrganizationConnection) *store.OrganizationConnection { v := *c; return &v }), orgMembers: maps.Clone(s.orgMembers), orgMemberRoles: maps.Clone(s.orgMemberRoles), orgLimits: s.orgLimits,
		roles: cloneMap(s.roles, cloneRole), rolePermissions: maps.Clone(s.rolePermissions), userPermissions: maps.Clone(s.userPermissions), roleMembers: maps.Clone(s.roleMembers),
		customDomains:          cloneMap(s.customDomains, (*store.CustomDomain).Clone),
		hostBindings:           cloneMap(s.hostBindings, func(h *store.HostBinding) *store.HostBinding { c := *h; return &c }),
		domainDefaults:         maps.Clone(s.domainDefaults),
		domainAttempts:         maps.Clone(s.domainAttempts),
		tenantAttempts:         cloneAttemptTimes(s.tenantAttempts),
		tlsAssets:              cloneMap(s.tlsAssets, (*store.TLSAsset).Clone),
		tlsLeases:              cloneMap(s.tlsLeases, func(l *store.TLSLease) *store.TLSLease { c := *l; return &c }),
		protection:             cloneMap(s.protection, func(p *protectionstate.State) *protectionstate.State { return p.Clone() }),
		proofs:                 maps.Clone(s.proofs),
		tenants:                cloneMap(s.tenants, cloneTenant),
		clients:                cloneMap(s.clients, cloneClient),
		resourceServers:        cloneMap(s.resourceServers, cloneResourceServer),
		clientGrants:           cloneMap(s.clientGrants, cloneClientGrant),
		userGrants:             cloneMap(s.userGrants, cloneUserGrant),
		signingKeys:            cloneMap(s.signingKeys, cloneSigningKey),
		customSigningKeys:      cloneMap(s.customSigningKeys, cloneCustomSigningKeySet),
		connections:            cloneMap(s.connections, cloneConnection),
		connectionKeys:         cloneMap(s.connectionKeys, (*store.ConnectionKey).Clone),
		directory:              s.directory.clone(),
		selfService:            s.selfService.clone(),
		passwordHistories:      clonePasswordHistories(s.passwordHistories),
		users:                  cloneMap(s.users, cloneUser),
		sessions:               cloneMap(s.sessions, cloneSession),
		transactions:           cloneMap(s.transactions, cloneAuthTransaction),
		authCodes:              cloneMap(s.authCodes, cloneAuthCode),
		pushedAuthRequests:     cloneMap(s.pushedAuthRequests, clonePushedAuthRequest),
		deviceCodes:            cloneMap(s.deviceCodes, cloneDeviceCode),
		refreshOrder:           maps.Clone(s.refreshOrder),
		refreshFamilyAliases:   maps.Clone(s.refreshFamilyAliases),
		refreshSequence:        s.refreshSequence,
		dpopProofs:             s.dpopProofs.clone(),
		quotaCounters:          maps.Clone(s.quotaCounters),
		refreshTokens:          cloneMap(s.refreshTokens, cloneRefreshToken),
		resetTickets:           cloneMap(s.resetTickets, cloneResetTicket),
		verifyTickets:          cloneMap(s.verifyTickets, cloneVerifyTicket),
		operators:              cloneMap(s.operators, cloneOperator),
		jobs:                   cloneMap(s.jobs, cloneJob),
		jobErrors:              cloneJobErrorMap(s.jobErrors),
		jobFiles:               cloneJobFiles(s.jobFiles),
		hostedLogins:           cloneMap(s.hostedLogins, func(c *store.HostedLoginConfig) *store.HostedLoginConfig { return c.Clone() }),
		emailProviders:         cloneMap(s.emailProviders, cloneEmailProvider),
		emailProviderRevisions: maps.Clone(s.emailProviderRevisions),
		emailTemplates:         cloneMap(s.emailTemplates, cloneEmailTemplate),
		emailNotifications:     maps.Clone(s.emailNotifications),
		fedAttempts:            cloneMap(s.fedAttempts, (*store.FederationAttempt).Clone),
		fedIdentities:          maps.Clone(s.fedIdentities),
		fedTokens:              cloneFedTokens(s.fedTokens),
		credentials:            cloneMap(s.credentials, cloneClientCredential),
		assertionJTIs:          maps.Clone(s.assertionJTIs),
		globalRevocationJTIs:   maps.Clone(s.globalRevocationJTIs),
		samlAssertions:         maps.Clone(s.samlAssertions),
		adProvisionings:        cloneMap(s.adProvisionings, (*store.ADProvisioning).Clone),
		adSessions:             cloneMap(s.adSessions, (*store.ADHubSession).Clone),
		myOrgConfigs:           cloneMap(s.myOrgConfigs, (*store.MyOrgClientConfig).Clone),
		cibaRequests:           cloneMap(s.cibaRequests, (*store.CIBARequest).Clone),
		forms:                  cloneMap(s.forms, (*store.Form).Clone),
		flows:                  cloneMap(s.flows, (*store.Flow).Clone),
		flowVault:              cloneMap(s.flowVault, (*store.FlowVaultConnection).Clone),
		flowExecutions:         cloneMap(s.flowExecutions, (*store.FlowExecution).Clone),
		connectedAccounts:      cloneMap(s.connectedAccounts, (*store.ConnectedAccount).Clone),
		deviceCredentials:      cloneMap(s.deviceCredentials, (*store.DeviceCredential).Clone),
		hierarchyKeys:          cloneMap(s.hierarchyKeys, (*store.HierarchyKey).Clone),
		connectionIcons:        cloneMap(s.connectionIcons, (*store.ConnectionIcon).Clone),
		promptRenderings:       cloneMap(s.promptRenderings, (*store.PromptRendering).Clone),
		networkACLs:            cloneMap(s.networkACLs, (*store.NetworkACL).Clone),
		networkACLRevisions:    maps.Clone(s.networkACLRevisions),
		clientRevisions:        maps.Clone(s.clientRevisions),
		connectSessions:        cloneMap(s.connectSessions, (*store.ConnectSession).Clone),
		myOrgRoles:             maps.Clone(s.myOrgRoles),
		myOrgClaims:            maps.Clone(s.myOrgClaims),
		exchangeProfiles:       cloneMap(s.exchangeProfiles, cloneValue[store.TokenExchangeProfile]),
	}
}

// restore reassigns every map from snap.
func (s *Store) restore(snap *state) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guardian, s.authenticators, s.mfaTokens, s.challenges, s.tickets, s.browsers = snap.guardian, snap.authenticators, snap.mfaTokens, snap.challenges, snap.tickets, snap.browsers
	s.phoneBackoff = snap.phoneBackoff
	s.phoneProviders, s.phoneTemplates, s.passwordlessCodes, s.webauthnSnoozes = snap.phoneProviders, snap.phoneTemplates, snap.passwordlessCodes, snap.webauthnSnoozes
	s.tenantEvents, s.eventStreams, s.eventDeliveries, s.eventSeq = snap.tenantEvents, snap.eventStreams, snap.eventDeliveries, snap.eventSeq
	s.refreshSeen = snap.refreshSeen
	s.logEvents, s.logStreams, s.logStats, s.logSeq = snap.logEvents, snap.logStreams, snap.logStats, snap.logSeq
	s.actions, s.actionVersions, s.builds, s.artifacts = snap.actions, snap.actionVersions, snap.builds, snap.artifacts
	s.modules, s.moduleVersions, s.actionJobs = snap.modules, snap.moduleVersions, snap.actionJobs
	s.bindingSets = snap.bindingSets
	s.bindings, s.executions, s.continues = snap.bindings, snap.executions, snap.continues
	s.orgInvitations, s.orgReceipts, s.orgClients, s.orgGrants, s.orgDomains = snap.orgInvitations, snap.orgReceipts, snap.orgClients, snap.orgGrants, snap.orgDomains
	s.orgs, s.orgConns, s.orgMembers, s.orgMemberRoles = snap.orgs, snap.orgConns, snap.orgMembers, snap.orgMemberRoles
	s.roles, s.rolePermissions, s.userPermissions, s.roleMembers = snap.roles, snap.rolePermissions, snap.userPermissions, snap.roleMembers
	s.customDomains, s.hostBindings, s.domainDefaults = snap.customDomains, snap.hostBindings, snap.domainDefaults
	s.domainAttempts, s.tenantAttempts = snap.domainAttempts, snap.tenantAttempts
	s.tlsAssets, s.tlsLeases = snap.tlsAssets, snap.tlsLeases
	s.protection, s.proofs = snap.protection, snap.proofs
	s.tenants, s.clients, s.resourceServers = snap.tenants, snap.clients, snap.resourceServers
	s.connectionKeys = snap.connectionKeys
	s.directory = snap.directory
	s.selfService = snap.selfService
	s.clientGrants, s.signingKeys, s.connections = snap.clientGrants, snap.signingKeys, snap.connections
	s.customSigningKeys = snap.customSigningKeys
	s.userGrants = snap.userGrants
	s.users, s.sessions, s.transactions = snap.users, snap.sessions, snap.transactions
	s.authCodes, s.refreshTokens, s.resetTickets = snap.authCodes, snap.refreshTokens, snap.resetTickets
	s.refreshOrder, s.refreshSequence = snap.refreshOrder, snap.refreshSequence
	s.refreshFamilyAliases = snap.refreshFamilyAliases
	s.dpopProofs, s.quotaCounters = snap.dpopProofs, snap.quotaCounters
	s.pushedAuthRequests, s.deviceCodes = snap.pushedAuthRequests, snap.deviceCodes
	s.verifyTickets = snap.verifyTickets
	s.operators, s.passwordHistories = snap.operators, snap.passwordHistories
	s.jobs, s.jobErrors, s.jobFiles = snap.jobs, snap.jobErrors, snap.jobFiles
	s.hostedLogins = snap.hostedLogins
	s.emailProviders, s.emailProviderRevisions = snap.emailProviders, snap.emailProviderRevisions
	s.emailTemplates, s.emailNotifications = snap.emailTemplates, snap.emailNotifications
	s.fedAttempts, s.fedIdentities, s.fedTokens = snap.fedAttempts, snap.fedIdentities, snap.fedTokens
	s.globalRevocationJTIs = snap.globalRevocationJTIs
	s.samlAssertions = snap.samlAssertions
	s.adProvisionings, s.adSessions = snap.adProvisionings, snap.adSessions
	s.myOrgConfigs, s.myOrgRoles, s.myOrgClaims = snap.myOrgConfigs, snap.myOrgRoles, snap.myOrgClaims
	s.cibaRequests = snap.cibaRequests
	s.forms, s.flows, s.flowVault, s.flowExecutions = snap.forms, snap.flows, snap.flowVault, snap.flowExecutions
	s.connectedAccounts, s.connectSessions = snap.connectedAccounts, snap.connectSessions
	s.deviceCredentials = snap.deviceCredentials
	s.hierarchyKeys = snap.hierarchyKeys
	s.connectionIcons = snap.connectionIcons
	s.promptRenderings = snap.promptRenderings
	s.networkACLs, s.networkACLRevisions = snap.networkACLs, snap.networkACLRevisions
	s.clientRevisions = snap.clientRevisions
	s.credentials, s.assertionJTIs, s.exchangeProfiles = snap.credentials, snap.assertionJTIs, snap.exchangeProfiles
}

func cloneFedTokens(m map[fedKey][]byte) map[fedKey][]byte {
	out := make(map[fedKey][]byte, len(m))
	for k, v := range m {
		out[k] = bytes.Clone(v)
	}
	return out
}

func cloneMap[K comparable, V any](m map[K]*V, clone func(*V) *V) map[K]*V {
	out := make(map[K]*V, len(m))
	for k, v := range maps.All(m) {
		out[k] = clone(v)
	}
	return out
}

func clonePasswordHistories(m map[key][][]byte) map[key][][]byte {
	out := make(map[key][][]byte, len(m))
	for k, h := range m {
		c := make([][]byte, len(h))
		for i, b := range h {
			c[i] = bytes.Clone(b)
		}
		out[k] = c
	}
	return out
}

func cloneJobErrorMap(m map[key][]store.JobError) map[key][]store.JobError {
	out := make(map[key][]store.JobError, len(m))
	for k, errs := range m {
		out[k] = cloneJobErrors(errs)
	}
	return out
}

func cloneJobFiles(m map[key]jobFile) map[key]jobFile {
	out := make(map[key]jobFile, len(m))
	for k, f := range m {
		out[k] = cloneJobFile(f)
	}
	return out
}

func cloneAttemptTimes(m map[string][]time.Time) map[string][]time.Time {
	out := make(map[string][]time.Time, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}
