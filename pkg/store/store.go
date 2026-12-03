// Package store re-exports zeroauthy's storage interfaces and domain types
// for code outside this module, such as external storage plugins. The
// definitions and their documentation live in internal/store; every name
// here is an alias, so values are interchangeable.
package store

import (
	"context"
	"github.com/zeroauthy/zeroauthy/internal/store"
)

type (
	OIDCLogout                     = store.OIDCLogout
	OIDCSupport                    = store.OIDCSupport
	OIDCLogoutSupporter            = store.OIDCLogoutSupporter
	ClientAddons                   = store.ClientAddons
	SAMLAddon                      = store.SAMLAddon
	SAMLAddonLogout                = store.SAMLAddonLogout
	SAMLSupporter                  = store.SAMLSupporter
	WSFedSupporter                 = store.WSFedSupporter
	CIMDSupporter                  = store.CIMDSupporter
	ADHubSupporter                 = store.ADHubSupporter
	MyOrgSupporter                 = store.MyOrgSupporter
	MyOrgStore                     = store.MyOrgStore
	MyOrgClientConfig              = store.MyOrgClientConfig
	CIBASupporter                  = store.CIBASupporter
	FormsFlowsRepo                 = store.FormsFlowsRepo
	FormsFlowsProvider             = store.FormsFlowsProvider
	FormsFlowsSupporter            = store.FormsFlowsSupporter
	Form                           = store.Form
	Flow                           = store.Flow
	FlowVaultConnection            = store.FlowVaultConnection
	FlowExecution                  = store.FlowExecution
	CIBAStore                      = store.CIBAStore
	CIBARequest                    = store.CIBARequest
	CIBADecision                   = store.CIBADecision
	CIBAStatus                     = store.CIBAStatus
	CIBAPoll                       = store.CIBAPoll
	TokenVaultSupporter            = store.TokenVaultSupporter
	TokenVaultStore                = store.TokenVaultStore
	NetworkACLsSupporter           = store.NetworkACLsSupporter
	DeviceCredentialStore          = store.DeviceCredentialStore
	DeviceCredential               = store.DeviceCredential
	DeviceCredentialsSupporter     = store.DeviceCredentialsSupporter
	NetworkACLStore                = store.NetworkACLStore
	NetworkACL                     = store.NetworkACL
	ConnectedAccount               = store.ConnectedAccount
	ConnectedAccountStatus         = store.ConnectedAccountStatus
	ConnectedAccountFilter         = store.ConnectedAccountFilter
	ConnectedAccountCursor         = store.ConnectedAccountCursor
	ConnectSession                 = store.ConnectSession
	ConnectSessionStatus           = store.ConnectSessionStatus
	ADHubStore                     = store.ADHubStore
	ADProvisioning                 = store.ADProvisioning
	ADHubSession                   = store.ADHubSession
	Directory                      = store.Directory
	DirectorySupporter             = store.DirectorySupporter
	UnimplementedDirectory         = store.UnimplementedDirectory
	SelfService                    = store.SelfService
	SelfServiceSupporter           = store.SelfServiceSupporter
	UnimplementedSelfService       = store.UnimplementedSelfService
	SelfServiceProfile             = store.SelfServiceProfile
	DirectorySync                  = store.DirectorySync
	DirectorySyncSupporter         = store.DirectorySyncSupporter
	UnimplementedDirectorySync     = store.UnimplementedDirectorySync
	DirectoryProvisioning          = store.DirectoryProvisioning
	SynchronizedGroup              = store.SynchronizedGroup
	SSOTicket                      = store.SSOTicket
	ConnectionProfile              = store.ConnectionProfile
	SCIMConfig                     = store.SCIMConfig
	SCIMMapping                    = store.SCIMMapping
	SCIMToken                      = store.SCIMToken
	Group                          = store.Group
	GroupMember                    = store.GroupMember
	GroupFilter                    = store.GroupFilter
	GroupRole                      = store.GroupRole
	SAMLParticipant                = store.SAMLParticipant
	SAMLSessionRecorder            = store.SAMLSessionRecorder
	SAMLReplayStore                = store.SAMLReplayStore
	GlobalRevocationStore          = store.GlobalRevocationStore
	SessionOrganizationRecorder    = store.SessionOrganizationRecorder
	SessionExpiryLister            = store.SessionExpiryLister
	ConnectionKey                  = store.ConnectionKey
	ConnectionKeys                 = store.ConnectionKeys
	ConnectionKeysSupporter        = store.ConnectionKeysSupporter
	UnimplementedConnectionKeys    = store.UnimplementedConnectionKeys
	MFASupporter                   = store.MFASupporter
	PhoneSupporter                 = store.PhoneSupporter
	WebAuthnSupporter              = store.WebAuthnSupporter
	ClientCredentialsSupporter     = store.ClientCredentialsSupporter
	ClientCredentials              = store.ClientCredentials
	ClientCredential               = store.ClientCredential
	TokenExchangeProfile           = store.TokenExchangeProfile
	SignedRequestObject            = store.SignedRequestObject
	UnimplementedClientCredentials = store.UnimplementedClientCredentials
	WebAuthn                       = store.WebAuthn
	WebAuthnSnooze                 = store.WebAuthnSnooze
	UnimplementedWebAuthn          = store.UnimplementedWebAuthn
	AuthMethod                     = store.AuthMethod
	ClientMobile                   = store.ClientMobile
	ClientMobileIOS                = store.ClientMobileIOS
	ClientMobileAndroid            = store.ClientMobileAndroid
	OrganizationsIISupporter       = store.OrganizationsIISupporter
	OrganizationsII                = store.OrganizationsII
	OrganizationQuery              = store.OrganizationQuery
	OrganizationSearchPage         = store.OrganizationSearchPage
	UnimplementedOrganizationsII   = store.UnimplementedOrganizationsII
	OrganizationInvitation         = store.OrganizationInvitation
	InvitationReceipt              = store.InvitationReceipt
	OrganizationClient             = store.OrganizationClient
	OrganizationDiscoveryDomain    = store.OrganizationDiscoveryDomain
)

type (
	RBAC                        = store.RBAC
	Actions                     = store.Actions
	UnimplementedActions        = store.UnimplementedActions
	ActionModule                = store.ActionModule
	ActionModuleVersion         = store.ActionModuleVersion
	ModuleRef                   = store.ModuleRef
	ModuleUser                  = store.ModuleUser
	ActionJob                   = store.ActionJob
	Action                      = store.Action
	ActionVersion               = store.ActionVersion
	ActionSecret                = store.ActionSecret
	ActionFilter                = store.ActionFilter
	Dependency                  = store.Dependency
	Build                       = store.Build
	BuildStatus                 = store.BuildStatus
	Binding                     = store.Binding
	BoundVersion                = store.BoundVersion
	Execution                   = store.Execution
	ExecutionResult             = store.ExecutionResult
	ContinueState               = store.ContinueState
	PageRequest                 = store.PageRequest
	Paged[T any]                = store.Paged[T]
	RBACSupporter               = store.RBACSupporter
	ActionsSupporter            = store.ActionsSupporter
	OrganizationsSupporter      = store.OrganizationsSupporter
	UnimplementedRBAC           = store.UnimplementedRBAC
	Organizations               = store.Organizations
	UnimplementedOrganizations  = store.UnimplementedOrganizations
	Organization                = store.Organization
	OrgBranding                 = store.OrgBranding
	OrgColors                   = store.OrgColors
	OrganizationConnection      = store.OrganizationConnection
	OrgPage                     = store.OrgPage
	OrgResult[T any]            = store.OrgResult[T]
	OrgLimits                   = store.OrgLimits
	Role                        = store.Role
	PermissionKey               = store.PermissionKey
	PermissionGrant             = store.PermissionGrant
	PermissionSource            = store.PermissionSource
	RBACPage                    = store.RBACPage
	RBACResult[T any]           = store.RBACResult[T]
	AuthorizationSnapshot       = store.AuthorizationSnapshot
	CustomDomains               = store.CustomDomains
	CustomDomain                = store.CustomDomain
	HostBinding                 = store.HostBinding
	TLSAssets                   = store.TLSAssets
	TLSAsset                    = store.TLSAsset
	TLSPublicData               = store.TLSPublicData
	TLSLease                    = store.TLSLease
	UnimplementedCustomDomains  = store.UnimplementedCustomDomains
	UnimplementedTLSAssets      = store.UnimplementedTLSAssets
	Protection                  = store.Protection
	ProtectionSettings          = store.ProtectionSettings
	BruteForcePolicy            = store.BruteForcePolicy
	SuspiciousIPPolicy          = store.SuspiciousIPPolicy
	SuspiciousIPStages          = store.SuspiciousIPStages
	ProtectionRate              = store.ProtectionRate
	BreachedPasswordPolicy      = store.BreachedPasswordPolicy
	BreachedPasswordStages      = store.BreachedPasswordStages
	ProtectionShields           = store.ProtectionShields
	BotPolicy                   = store.BotPolicy
	CAPTCHAPolicy               = store.CAPTCHAPolicy
	CAPTCHAProvider             = store.CAPTCHAProvider
	ArkoseProvider              = store.ArkoseProvider
	AuthChallengeProvider       = store.AuthChallengeProvider
	RecaptchaEnterpriseProvider = store.RecaptchaEnterpriseProvider
	ProtectionKey               = store.ProtectionKey
	ProtectionLimit             = store.ProtectionLimit
	ProtectionReceipt           = store.ProtectionReceipt
	ProtectionAdmission         = store.ProtectionAdmission
	ProtectionBlock             = store.ProtectionBlock
	ProtectionFilter            = store.ProtectionFilter
	UnimplementedProtection     = store.UnimplementedProtection

	HostedLoginConfig            = store.HostedLoginConfig
	HostedLoginState             = store.HostedLoginState
	HostedLogins                 = store.HostedLogins
	UnimplementedHostedLogins    = store.UnimplementedHostedLogins
	MicrosoftFederationSupporter = store.MicrosoftFederationSupporter
	GitHubFederationSupporter    = store.GitHubFederationSupporter
	SocialFederationSupporter    = store.SocialFederationSupporter
	Federation                   = store.Federation
	FederationAttempt            = store.FederationAttempt
	FederationEndpoints          = store.FederationEndpoints
	FederatedIdentityKey         = store.FederatedIdentityKey
	UnimplementedFederation      = store.UnimplementedFederation
	Store                        = store.Store
	Tenants                      = store.Tenants
	Clients                      = store.Clients
	ResourceServers              = store.ResourceServers
	ClientGrants                 = store.ClientGrants
	UserGrants                   = store.UserGrants
	SigningKeys                  = store.SigningKeys
	CustomSigningKeys            = store.CustomSigningKeys
	Connections                  = store.Connections
	PasswordHistories            = store.PasswordHistories
	Users                        = store.Users
	Sessions                     = store.Sessions
	AuthTransactions             = store.AuthTransactions
	AuthCodes                    = store.AuthCodes
	PushedAuthRequests           = store.PushedAuthRequests
	DeviceCodes                  = store.DeviceCodes
	RefreshTokens                = store.RefreshTokens
	PasswordResetTickets         = store.PasswordResetTickets
	EmailVerificationTickets     = store.EmailVerificationTickets
	Operators                    = store.Operators
	Jobs                         = store.Jobs
	EmailProviders               = store.EmailProviders
	EmailTemplates               = store.EmailTemplates
	EmailNotifications           = store.EmailNotifications

	Tenant                          = store.Tenant
	Branding                        = store.Branding
	CustomText                      = store.CustomText
	AppType                         = store.AppType
	ClientSecret                    = store.ClientSecret
	Client                          = store.Client
	RefreshTokenPolicy              = store.RefreshTokenPolicy
	Scope                           = store.Scope
	ResourceServer                  = store.ResourceServer
	ClientGrant                     = store.ClientGrant
	ClientGrantFilter               = store.ClientGrantFilter
	Page                            = store.Page
	UserGrant                       = store.UserGrant
	SubjectTypeAuthorization        = store.SubjectTypeAuthorization
	KeyStatus                       = store.KeyStatus
	SigningKey                      = store.SigningKey
	SigningKeyRotation              = store.SigningKeyRotation
	CustomSigningKeySet             = store.CustomSigningKeySet
	PasswordOptions                 = store.PasswordOptions
	PasswordComplexity              = store.PasswordComplexity
	PasswordHistory                 = store.PasswordHistory
	PasswordDictionary              = store.PasswordDictionary
	PasswordProfileData             = store.PasswordProfileData
	ConnectionFilter                = store.ConnectionFilter
	Connection                      = store.Connection
	Identity                        = store.Identity
	User                            = store.User
	LoginSession                    = store.LoginSession
	AuthTransaction                 = store.AuthTransaction
	AuthCode                        = store.AuthCode
	PushedAuthRequest               = store.PushedAuthRequest
	DeviceCode                      = store.DeviceCode
	DeviceCodeStatus                = store.DeviceCodeStatus
	DeviceDecision                  = store.DeviceDecision
	DevicePoll                      = store.DevicePoll
	DevicePollOutcome               = store.DevicePollOutcome
	RefreshToken                    = store.RefreshToken
	PasswordResetTicket             = store.PasswordResetTicket
	EmailVerificationTicket         = store.EmailVerificationTicket
	UserGrantFilter                 = store.UserGrantFilter
	ClientFilter                    = store.ClientFilter
	Operator                        = store.Operator
	JobType                         = store.JobType
	JobStatus                       = store.JobStatus
	JobSummary                      = store.JobSummary
	Job                             = store.Job
	JobErrorItem                    = store.JobErrorItem
	JobError                        = store.JobError
	EmailProvider                   = store.EmailProvider
	EmailTemplate                   = store.EmailTemplate
	EmailNotification               = store.EmailNotification
	UnimplementedEmailProviders     = store.UnimplementedEmailProviders
	UnimplementedEmailTemplates     = store.UnimplementedEmailTemplates
	UnimplementedEmailNotifications = store.UnimplementedEmailNotifications
)

var (
	ErrCustomDomainRepositoryUnavailable = store.ErrCustomDomainRepositoryUnavailable
	ErrTLSAssetRepositoryUnavailable     = store.ErrTLSAssetRepositoryUnavailable
	ErrNotFound                          = store.ErrNotFound
	ErrConflict                          = store.ErrConflict
	ErrAlreadyUsed                       = store.ErrAlreadyUsed
	ErrPrecondition                      = store.ErrPrecondition
	ErrInvalid                           = store.ErrInvalid
	ErrEmailRepositoryUnavailable        = store.ErrEmailRepositoryUnavailable
	ErrFederationUnavailable             = store.ErrFederationUnavailable

	ScriptNames      = store.ScriptNames
	CharacterTypes   = store.CharacterTypes
	LegacyComplexity = store.LegacyComplexity
)

const (
	HostCanonical       = store.HostCanonical
	HostOperator        = store.HostOperator
	HostPublic          = store.HostPublic
	HostOrigin          = store.HostOrigin
	TLSAssetAccount     = store.TLSAssetAccount
	TLSAssetOrder       = store.TLSAssetOrder
	TLSAssetCertificate = store.TLSAssetCertificate
	TLSAssetChallenge   = store.TLSAssetChallenge
	TLSAssetDNSIntent   = store.TLSAssetDNSIntent
	AttemptPending      = store.AttemptPending
	AttemptClaimed      = store.AttemptClaimed
	AttemptFinished     = store.AttemptFinished
	DeviceCodePending   = store.DeviceCodePending
	DeviceCodeApproved  = store.DeviceCodeApproved
	DeviceCodeDenied    = store.DeviceCodeDenied
	DeviceCodeConsumed  = store.DeviceCodeConsumed

	PollPending  = store.PollPending
	PollSlowDown = store.PollSlowDown
	PollApproved = store.PollApproved
	PollDenied   = store.PollDenied
	PollExpired  = store.PollExpired
	PollInvalid  = store.PollInvalid

	MinPollGap = store.MinPollGap

	AppTypeSPA            = store.AppTypeSPA
	AppTypeRegularWeb     = store.AppTypeRegularWeb
	AppTypeNative         = store.AppTypeNative
	AppTypeNonInteractive = store.AppTypeNonInteractive

	AuthMethodNone              = store.AuthMethodNone
	AuthMethodClientSecretPost  = store.AuthMethodClientSecretPost
	AuthMethodClientSecretBasic = store.AuthMethodClientSecretBasic

	SecurityModeStrict     = store.SecurityModeStrict
	SecurityModePermissive = store.SecurityModePermissive

	RedirectionPolicyOpenRedirectProtection = store.RedirectionPolicyOpenRedirectProtection
	RedirectionPolicyAllowAlways            = store.RedirectionPolicyAllowAlways

	PolicyAllowAll           = store.PolicyAllowAll
	PolicyRequireClientGrant = store.PolicyRequireClientGrant
	PolicyDenyAll            = store.PolicyDenyAll

	SubjectTypeUser   = store.SubjectTypeUser
	SubjectTypeClient = store.SubjectTypeClient

	KeyNext     = store.KeyNext
	KeyCurrent  = store.KeyCurrent
	KeyPrevious = store.KeyPrevious
	KeyRevoked  = store.KeyRevoked

	StrategyDatabase = store.StrategyDatabase

	OperatorAllTenants = store.OperatorAllTenants

	JobUsersImport       = store.JobUsersImport
	JobUsersExport       = store.JobUsersExport
	JobVerificationEmail = store.JobVerificationEmail
	JobPending           = store.JobPending
	JobProcessing        = store.JobProcessing
	JobCompleted         = store.JobCompleted
	JobFailed            = store.JobFailed
	JobMaxAttempts       = store.JobMaxAttempts
	JobMaxChunk          = store.JobMaxChunk
	JobMaxRuntime        = store.JobMaxRuntime
	JobDetailTimedOut    = store.JobDetailTimedOut
	JobDetailWorkerLost  = store.JobDetailWorkerLost

	OriginAPI = store.OriginAPI

	ScriptLogin          = store.ScriptLogin
	ScriptGetUser        = store.ScriptGetUser
	ScriptCreate         = store.ScriptCreate
	ScriptVerify         = store.ScriptVerify
	ScriptChangePassword = store.ScriptChangePassword
	ScriptDelete         = store.ScriptDelete
	ScriptChangeEmail    = store.ScriptChangeEmail

	RootAttributesOnEachLogin  = store.RootAttributesOnEachLogin
	RootAttributesOnFirstLogin = store.RootAttributesOnFirstLogin

	CharacterTypeUppercase = store.CharacterTypeUppercase
	CharacterTypeLowercase = store.CharacterTypeLowercase
	CharacterTypeNumber    = store.CharacterTypeNumber
	CharacterTypeSpecial   = store.CharacterTypeSpecial

	CharacterTypeRuleAll         = store.CharacterTypeRuleAll
	CharacterTypeRuleThreeOfFour = store.CharacterTypeRuleThreeOfFour

	PasswordAllow = store.PasswordAllow
	PasswordBlock = store.PasswordBlock

	MaxLengthError    = store.MaxLengthError
	MaxLengthTruncate = store.MaxLengthTruncate

	DictionaryEn10k  = store.DictionaryEn10k
	DictionaryEn100k = store.DictionaryEn100k
)

var ErrProtectionUnimplemented = store.ErrProtectionUnimplemented
var CloneMRRTPolicies = store.CloneMRRTPolicies
var CloneSettings = store.CloneSettings

// ValidateProtectionSecrets rejects accidental plaintext CAPTCHA persistence.
var ValidateProtectionSecrets = store.ValidateProtectionSecrets

const (
	ProtectionBruteForce                = store.ProtectionBruteForce
	ProtectionSuspiciousIPLogin         = store.ProtectionSuspiciousIPLogin
	ProtectionSuspiciousIPRegistration  = store.ProtectionSuspiciousIPRegistration
	ProtectionSuspiciousIPTokenExchange = store.ProtectionSuspiciousIPTokenExchange
	ProtectionResetMail                 = store.ProtectionResetMail
)

var ErrRBACUnavailable = store.ErrRBACUnavailable
var ErrOrganizationsUnavailable = store.ErrOrganizationsUnavailable
var ErrOrganizationsIIUnavailable = store.ErrOrganizationsIIUnavailable
var ErrActionsUnavailable = store.ErrActionsUnavailable
var ErrBuildNotReady = store.ErrBuildNotReady

var OrganizationsIISupported = store.OrganizationsIISupported

// Logs v1 storage contracts.
type (
	Logs              = store.Logs
	LogsSupporter     = store.LogsSupporter
	UnimplementedLogs = store.UnimplementedLogs
	LogEvent          = store.LogEvent
	LogQuery          = store.LogQuery
	LogPage           = store.LogPage
	DailyStatDelta    = store.DailyStatDelta
	DailyStat         = store.DailyStat
	LogStream         = store.LogStream
	LogStreamFilter   = store.LogStreamFilter
	LogStreamPII      = store.LogStreamPII
	LogStreamDelivery = store.LogStreamDelivery
)

var ErrLogsUnavailable = store.ErrLogsUnavailable

func FormatLogID(seq int64) string        { return store.FormatLogID(seq) }
func ParseLogID(id string) (int64, error) { return store.ParseLogID(id) }

type OrganizationMembershipWriter = store.OrganizationMembershipWriter

func AddMembersResult(ctx context.Context, repository Organizations, tenantID, orgID string, userIDs []string) ([]string, error) {
	return store.AddMembersResult(ctx, repository, tenantID, orgID, userIDs)
}

// Events v1 storage contracts.
type (
	TenantEvent         = store.TenantEvent
	EventStream         = store.EventStream
	DeliveryAttempt     = store.DeliveryAttempt
	EventDelivery       = store.EventDelivery
	DeliveryFilter      = store.DeliveryFilter
	DeliveryOutcome     = store.DeliveryOutcome
	Events              = store.Events
	EventsSupporter     = store.EventsSupporter
	UnimplementedEvents = store.UnimplementedEvents
)

var ErrEventsUnavailable = store.ErrEventsUnavailable

type (
	MFA              = store.MFA
	UnimplementedMFA = store.UnimplementedMFA
	GuardianSettings = store.GuardianSettings
	Authenticator    = store.Authenticator
	MFAToken         = store.MFAToken
	MFAChallenge     = store.MFAChallenge
	EnrollmentTicket = store.EnrollmentTicket
	MFABrowser       = store.MFABrowser
)

var ErrMFAUnavailable = store.ErrMFAUnavailable
var ErrPhoneUnavailable = store.ErrPhoneUnavailable

// ErrClientCredentialsUnavailable means the driver lacks the client_credentials.v1 capability.
var ErrClientCredentialsUnavailable = store.ErrClientCredentialsUnavailable

// ErrWebAuthnUnavailable means the driver lacks the webauthn.v1 capability.
var ErrWebAuthnUnavailable = store.ErrWebAuthnUnavailable

var ErrConnectionKeysUnavailable = store.ErrConnectionKeysUnavailable

type (
	RefreshTokensIISupporter = store.RefreshTokensIISupporter
	DPoP                     = store.DPoP
	TokenQuotas              = store.TokenQuotas
	TokenQuota               = store.TokenQuota
	DefaultTokenQuota        = store.DefaultTokenQuota
	QuotaSubject             = store.QuotaSubject
	QuotaState               = store.QuotaState
	QuotaBucket              = store.QuotaBucket
	MRRTPolicy               = store.MRRTPolicy
	ProofOfPossession        = store.ProofOfPossession
	RefreshTokenDevice       = store.RefreshTokenDevice
)

var ErrRefreshTokensIISupportLost = store.ErrRefreshTokensIISupportLost

var ErrRefreshTokensIIUnavailable = store.ErrRefreshTokensIIUnavailable

var ErrOIDCLogoutUnavailable = store.ErrOIDCLogoutUnavailable

// ErrSAMLUnavailable reports a plugin without saml.v1 (Plan 37a).
var ErrSAMLUnavailable = store.ErrSAMLUnavailable

// CheckSAMLSupport reports whether s implements saml.v1.
func CheckSAMLSupport(ctx context.Context, s Store) error { return store.CheckSAMLSupport(ctx, s) }

// ErrCIMDUnavailable reports a plugin without cimd.v1 (Plan 41b).
var ErrCIMDUnavailable = store.ErrCIMDUnavailable

// CheckCIMDSupport reports whether s implements cimd.v1.
func CheckCIMDSupport(ctx context.Context, s Store) error { return store.CheckCIMDSupport(ctx, s) }

// ErrWSFedUnavailable reports a plugin without wsfed.v1 (Plan 37b).
var ErrWSFedUnavailable = store.ErrWSFedUnavailable

// CheckWSFedSupport reports whether s implements wsfed.v1.
func CheckWSFedSupport(ctx context.Context, s Store) error { return store.CheckWSFedSupport(ctx, s) }

// ErrADHubUnavailable reports a plugin without ad_hub.v1 (Plan 38a).
var ErrADHubUnavailable = store.ErrADHubUnavailable

// ADHub returns s's AD/LDAP store after checking ad_hub.v1.
func ADHub(ctx context.Context, s Store) (ADHubStore, error) { return store.ADHub(ctx, s) }

// ErrDirectoryUnavailable reports a plugin without scim.v1 (Plan 37c).
var ErrDirectoryUnavailable = store.ErrDirectoryUnavailable

// ErrSCIMTokenLimit reports a SCIM token beyond the per-connection limit.
var ErrSCIMTokenLimit = store.ErrSCIMTokenLimit

// ErrSelfServiceUnavailable reports a plugin without scim.v1 version 2.
var ErrSelfServiceUnavailable = store.ErrSelfServiceUnavailable

// ErrDirectorySyncUnavailable reports a plugin without scim.v1 version 3.
var ErrDirectorySyncUnavailable = store.ErrDirectorySyncUnavailable

// ErrMyOrgUnavailable reports a plugin without my_org.v1 (Plan 42b).
var ErrMyOrgUnavailable = store.ErrMyOrgUnavailable

// MyOrg returns s's My Organization store after checking my_org.v1.
func MyOrg(ctx context.Context, s Store) (MyOrgStore, error) { return store.MyOrg(ctx, s) }

// ErrCIBAUnavailable reports a plugin without ciba.v1 (Plan 41c).
var ErrCIBAUnavailable = store.ErrCIBAUnavailable

// ErrFormsFlowsUnavailable reports a plugin without forms_flows.v1 (Plan 38b).
var ErrFormsFlowsUnavailable = store.ErrFormsFlowsUnavailable

// FormsFlows returns s's forms and flows repository after checking forms_flows.v1.
func FormsFlows(ctx context.Context, s Store) (FormsFlowsRepo, error) {
	return store.FormsFlows(ctx, s)
}

// FormsFlowsVia forwards forms_flows.v1 from s, for store wrappers.
func FormsFlowsVia(s Store) FormsFlowsRepo { return store.FormsFlowsVia(s) }

// ErrTokenVaultUnavailable reports a plugin without token_vault.v1 (Plan 43).
var ErrTokenVaultUnavailable = store.ErrTokenVaultUnavailable

// ErrNetworkACLsUnavailable reports a plugin without network_acls.v1 (Plan 38c).
var ErrNetworkACLsUnavailable = store.ErrNetworkACLsUnavailable

// ErrNetworkACLLimit is a create beyond MaxNetworkACLs (Plan 38c).
var ErrNetworkACLLimit = store.ErrNetworkACLLimit

// CIBA returns s's CIBA store after checking ciba.v1.
func CIBA(ctx context.Context, s Store) (CIBAStore, error) { return store.CIBA(ctx, s) }

var ErrDeviceCredentialsUnavailable = store.ErrDeviceCredentialsUnavailable

// Connection icons are an optional tenant-scoped storage capability.
type (
	ConnectionIcon           = store.ConnectionIcon
	ConnectionIconCursor     = store.ConnectionIconCursor
	ConnectionIcons          = store.ConnectionIcons
	ConnectionIconsProvider  = store.ConnectionIconsProvider
	ConnectionIconsSupporter = store.ConnectionIconsSupporter
)

var ErrConnectionIconsUnavailable = store.ErrConnectionIconsUnavailable

func IconStore(ctx context.Context, s Store) (ConnectionIcons, error) {
	return store.IconStore(ctx, s)
}

func ValidateConnectionIcon(icon *ConnectionIcon) error {
	return store.ValidateConnectionIcon(icon)
}

func ValidateConnectionIconListLimit(limit int) error {
	return store.ValidateConnectionIconListLimit(limit)
}
