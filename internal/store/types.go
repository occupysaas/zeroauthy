// Exported through pkg/store; add new names there too.

package store

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// Tenant is an isolated identity domain with its own clients, users,
// connections and signing keys.
type Tenant struct {
	DefaultTokenQuota *DefaultTokenQuota
	// DomainRPIDs maps an operator alias host (seed domains) to its WebAuthn
	// relying party ID override (Plan 33b R2); absent hosts use themselves.
	DomainRPIDs map[string]string
	// CanonicalHost is the immutable canonical identity initialized by registry reconciliation.
	CanonicalHost string
	ID            string
	// Name is unique and also serves as the subdomain under
	// server.base_domain.
	Name         string
	FriendlyName string
	SupportEmail string
	SupportURL   string
	PictureURL   string
	// SettingsExtra contains validated, stored-only public settings. It never
	// overrides typed settings and does not imply runtime enforcement.
	SettingsExtra map[string]any
	// SettingsPresence records explicit typed values whose zero value also means
	// a legacy default. Currently device_flow.mask=true preserves an explicit
	// empty mask; missing/false means the legacy default. Null device_flow clears
	// that presence. Persist it alongside SettingsExtra in every driver.
	SettingsPresence map[string]bool
	// IdentityEpoch increases with every user deletion or federated identity
	// removal/transfer, in the same transaction; pending federation attempts
	// captured at an older epoch cannot complete. Maintained through
	// Federation, never by Tenants.Update.
	IdentityEpoch      int64
	ProtectionSettings ProtectionSettings
	// ProtectionSettingsInitialized distinguishes an absent policy from explicit
	// disabled values; initialization/legacy migration occurs once transactionally.
	ProtectionSettingsInitialized bool
	EphemeralSessionLifetime      int    // seconds; zero means 72 hours
	IdleEphemeralSessionLifetime  int    // seconds; zero means 24 hours
	SessionCookieMode             string // persistent (default) or non-persistent
	// Domains are normalized hosts that resolve to this tenant.
	Domains []string
	// DefaultAudience is used when a token request has no audience.
	DefaultAudience string
	// AllowedLogoutURLs are where /v2/logout may send a browser when the
	// request names no client.
	AllowedLogoutURLs []string
	// EnabledLocales are the languages hosted pages may use; the first is
	// the default. Empty means ["en"].
	EnabledLocales []string
	// CustomText overrides hosted-page text per language.
	CustomText CustomText
	// SessionLifetime and IdleSessionLifetime bound login sessions, in
	// seconds. Zero means the defaults (7 days and 3 days).
	SessionLifetime     int
	IdleSessionLifetime int
	Branding            Branding
	// DefaultDirectory is the name of the connection the password grant
	// authenticates against.
	DefaultDirectory string
	// SkipNonVerifiableCallbackURIConfirmationPrompt skips the confirmation
	// prompt for third-party apps with non-verifiable callback URIs.
	SkipNonVerifiableCallbackURIConfirmationPrompt bool
	// UseScopeDescriptionsForConsent shows scope descriptions on the consent prompt.
	UseScopeDescriptionsForConsent bool
	// PushedAuthorizationRequestsSupported allows /oauth/par and request_uri
	// at /authorize (RFC 9126).
	PushedAuthorizationRequestsSupported bool
	// DeviceFlowCharset ("base20" or "digits") and DeviceFlowMask shape the
	// user codes of the device flow. Empty means the defaults: base20 and
	// "****-****".
	DeviceFlowCharset string
	DeviceFlowMask    string
	// Reserved marks the tenant zeroauthy runs for itself (`system`, whose
	// users are the console operators). The store does not act on it.
	Reserved bool
	// Seeded marks a tenant defined by the seed file. The console shows a
	// banner on it: the next start overwrites edits to what the seed defines.
	Seeded bool
	// Origin is OriginAPI for a tenant created through the system API,
	// which the seed never touches; empty otherwise.
	Origin string

	CreatedAt time.Time
}

// OperatorAllTenants in Operator.Tenants grants every tenant.
const OperatorAllTenants = "*"

// Operator flags a user of the system tenant as a console operator.
type Operator struct {
	TenantID string // the system tenant's ID
	UserID   string
	// Tenants are the names of the tenants the operator manages;
	// ["*"] (OperatorAllTenants) means every tenant.
	Tenants   []string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// AppType is the kind of application a client represents.
type AppType string

const (
	AppTypeSPA            AppType = "spa"
	AppTypeRegularWeb     AppType = "regular_web"
	AppTypeNative         AppType = "native"
	AppTypeNonInteractive AppType = "non_interactive"
)

// Token endpoint client authentication methods (RFC 7591 names).
const (
	AuthMethodNone              = "none"
	AuthMethodClientSecretPost  = "client_secret_post"
	AuthMethodClientSecretBasic = "client_secret_basic"
	// AuthMethodPrivateKeyJWT is the method authenticateClient reports for a
	// signed client assertion. It is never stored in TokenEndpointAuthMethod.
	AuthMethodPrivateKeyJWT = "private_key_jwt"
)

// ClientSecret is one credential of a confidential client. Several can be
// valid at once to allow rotation. Exactly one of Hash and Sealed is set:
// Sealed is the current form (D-0038), Hash the legacy one, which keeps
// authenticating but cannot be revealed.
type ClientSecret struct {
	Hash      string // legacy argon2id PHC string, see internal/secrets
	Sealed    []byte // envelope from keys.SealClientSecret
	CreatedAt time.Time
	ExpiresAt *time.Time // nil means the secret does not expire
}

// Client is an application registered in a tenant.
type Client struct {
	// Metadata is the public client_metadata used by ACUL filters.
	Metadata map[string]string
	// Addons are the application add-ons (Plan 37a); nil means none.
	Addons *ClientAddons
	// ClientAliases are the realms accepted as wtrealm besides the client
	// ID (Plan 37b); unique within the tenant (LR37b-3).
	ClientAliases []string
	// FormTemplate is stored and returned only (LR37b-5).
	FormTemplate             string
	OIDCSupport              *OIDCSupport
	OIDCLogout               *OIDCLogout
	IDTokenAlg               string // Empty means RS256.
	RequireProofOfPossession bool
	TokenQuota               *TokenQuota
	// NativeSocialLogin stores provider-specific native exchange switches.
	NativeSocialLogin map[string]bool
	// Mobile holds native app identities for passkey association files.
	Mobile                  *ClientMobile
	InitiateLoginURI        string
	TenantID                string
	ClientID                string
	Name                    string
	AppType                 AppType
	Secrets                 []ClientSecret
	TokenEndpointAuthMethod string
	GrantTypes              []string
	Callbacks               []string
	AllowedLogoutURLs       []string
	WebOrigins              []string
	AllowedOrigins          []string
	// IDTokenLifetime in seconds; zero means the default (36000).
	IDTokenLifetime int
	RefreshToken    RefreshTokenPolicy
	CreatedAt       time.Time

	// IsFirstParty is true for first-party applications.
	IsFirstParty bool
	// ThirdPartySecurityMode is SecurityModeStrict or SecurityModePermissive;
	// empty for first-party clients.
	ThirdPartySecurityMode string
	// RedirectionPolicy is a RedirectionPolicy* value; empty means the
	// default for the client's party.
	RedirectionPolicy string
	// SkipNonVerifiableCallbackURIConfirmationPrompt overrides the tenant's
	// value; nil means the tenant's value applies.
	SkipNonVerifiableCallbackURIConfirmationPrompt *bool
	// RequirePushedAuthorizationRequests refuses /authorize requests that
	// do not name a pushed request. Only for confidential clients of a
	// tenant that allows PAR.
	RequirePushedAuthorizationRequests bool
	// Origin records who created the client: OriginAPI for the Management
	// API (and the console), empty for the seed or zeroauthy itself. The
	// seed never touches API-created clients.
	Origin string

	// OrganizationUsage is an OrgUsage* value; empty means unset, which
	// behaves as OrgUsageDeny (D-0055).
	OrganizationUsage string
	// OrganizationRequireBehavior is an OrgBehavior* value; empty means
	// unset, which behaves as OrgBehaviorNoPrompt.
	OrganizationRequireBehavior string
	// OrganizationDiscoveryMethods are OrgDiscovery* values, set only with
	// OrgBehaviorPreLoginPrompt; nil means unset.
	OrganizationDiscoveryMethods []string

	// PrivateKeyJWTCredentials are the ids of the ClientCredentials allowed
	// to sign client assertions; nil means client_authentication_methods is
	// null (private_key_jwt not enabled).
	PrivateKeyJWTCredentials []string
	// SignedRequestObject is the client's JAR policy; nil means unset.
	SignedRequestObject *SignedRequestObject
	// TokenExchangeTypes are the subject_token_type values for which the
	// client may use any profile of that type (token_exchange.allow_any_profile_of_type).
	TokenExchangeTypes []string
	// AsyncApprovalNotificationChannels are how a user is asked to approve a
	// CIBA request (Plan 41c); only "email" is delivered. Nil means unset.
	AsyncApprovalNotificationChannels []string
	// External is set on clients registered dynamically or from a Client ID
	// Metadata Document (Plan 41b); nil for regular clients.
	External *ClientExternalMetadata
}

// External metadata types and creators (Plan 41b, Auth0's
// external_metadata_type and external_metadata_created_by).
const (
	ExternalMetadataCIMD = "cimd"
	ExternalMetadataDCR  = "dcr"

	ExternalCreatedByAdmin  = "admin"
	ExternalCreatedByClient = "client"

	ExternalStatusAvailable   = "available"
	ExternalStatusUnavailable = "unavailable"
)

// ClientExternalMetadata records how a client was registered (Plan 41b).
type ClientExternalMetadata struct {
	// Type is ExternalMetadataCIMD or ExternalMetadataDCR.
	Type string `json:"type"`
	// CreatedBy is ExternalCreatedByAdmin or ExternalCreatedByClient.
	CreatedBy string `json:"created_by"`
	// ClientID is the Client ID Metadata Document URL (CIMD only); unique
	// within the tenant.
	ClientID string `json:"client_id,omitempty"`
	// Status is an ExternalStatus* value (CIMD only).
	Status string `json:"status,omitempty"`
	// FetchedAt is the last successful fetch of the document; ExpiresAt is
	// when the cached document must be fetched again (CIMD only).
	FetchedAt time.Time `json:"fetched_at,omitzero"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// ExternalClientID is c's Client ID Metadata Document URL, or "".
func (c *Client) ExternalClientID() string {
	if c == nil || c.External == nil {
		return ""
	}
	return c.External.ClientID
}

// SignedRequestObject is a client's signed authorization request (JAR)
// policy: Required refuses unsigned requests; Credentials are the
// ClientCredential ids that may sign them.
type SignedRequestObject struct {
	Required    bool
	Credentials []string
}

// Client organization settings (D-0055).
const (
	OrgUsageDeny    = "deny"
	OrgUsageAllow   = "allow"
	OrgUsageRequire = "require"

	OrgBehaviorNoPrompt        = "no_prompt"
	OrgBehaviorPreLoginPrompt  = "pre_login_prompt"
	OrgBehaviorPostLoginPrompt = "post_login_prompt"

	OrgDiscoveryEmail = "email"
	OrgDiscoveryName  = "organization_name"
)

// OriginAPI marks a client, tenant, resource server or client grant created through the Management or
// system API.
const OriginAPI = "api"

// Scope is a permission defined by a resource server.
type Scope struct {
	Value       string
	Description string
}

// ProofOfPossession configures sender constraints for an API.
type ProofOfPossession struct {
	Mechanism   string `json:"mechanism" yaml:"mechanism"`
	Required    bool   `json:"required" yaml:"required"`
	RequiredFor string `json:"required_for,omitempty" yaml:"required_for"`
}

// ResourceServer is an API that access tokens are issued for. Identifier
// is the value of the audience parameter and aud claim.
type ResourceServer struct {
	ProofOfPossession                      *ProofOfPossession
	AllowOnlineAccess                      bool
	AllowOnlineAccessWithEphemeralSessions bool

	EnforcePolicies bool
	TokenDialect    string
	TenantID        string
	ID              string
	Identifier      string
	Name            string
	Scopes          []Scope
	SigningAlg      string
	TokenLifetime   int // seconds; 0 means the default
	// TokenLifetimeForWeb is Auth0's lifetime for tokens issued by implicit
	// and hybrid flows. zeroauthy has neither, so it only stores and reports
	// it; 0 means the default.
	TokenLifetimeForWeb int
	AllowOfflineAccess  bool
	CreatedAt           time.Time

	// SkipConsentForVerifiableFirstPartyClients skips the consent prompt
	// for first-party clients with verifiable callback URIs.
	SkipConsentForVerifiableFirstPartyClients bool
	SubjectTypeAuthorization                  SubjectTypeAuthorization

	// IsSystem marks an API zeroauthy defines itself, such as a tenant's
	// Management API (Auth0's is_system). The store does not act on it.
	IsSystem bool
	// SigningSecretSealed is the sealed HS256 signing secret; empty for
	// other algorithms.
	SigningSecretSealed []byte
	// Origin records who created the API: OriginAPI for the Management API
	// (and the console), empty for the seed or zeroauthy itself. The seed
	// never touches API-created resource servers.
	Origin string
}

// Security modes of third-party applications.
const (
	SecurityModeStrict     = "strict"
	SecurityModePermissive = "permissive"
)

// Redirection policies of applications.
const (
	RedirectionPolicyOpenRedirectProtection = "open_redirect_protection"
	RedirectionPolicyAllowAlways            = "allow_always"
)

// API access policies.
const (
	PolicyAllowAll           = "allow_all"
	PolicyRequireClientGrant = "require_client_grant"
	PolicyDenyAll            = "deny_all"
)

// Subject types of client grants and access policies.
const (
	SubjectTypeUser   = "user"
	SubjectTypeClient = "client"
)

// WithDefaults returns a copy with empty SubjectType read as a client grant
// and empty OrganizationUsage as deny. Drivers apply it in Create and Update.
func (g *ClientGrant) WithDefaults() *ClientGrant {
	out := *g
	if out.OrganizationUsage == "" {
		out.OrganizationUsage = "deny"
	}
	if out.SubjectType == "" {
		out.SubjectType = SubjectTypeClient
	}
	return &out
}

// SubjectTypeAuthorization is an API's access policy for user flows and
// for client credentials (Auth0's subject_type_authorization). An empty
// policy means the default: allow_all for User, require_client_grant for
// Client.
type SubjectTypeAuthorization struct {
	User   string
	Client string
}

// ClientGrant authorizes a client to obtain tokens for an audience,
// limited to Scopes. SubjectType says whether it applies to user flows
// or to client credentials.
type ClientGrant struct {
	TenantID    string
	ID          string
	ClientID    string
	Audience    string
	Scopes      []string
	SubjectType string // SubjectTypeUser or SubjectTypeClient
	CreatedAt   time.Time
	// AllowAllScopes grants every scope the API defines when a token is
	// issued, so scopes added later are covered; Scopes is then empty
	// (Auth0's allow_all_scopes).
	AllowAllScopes bool
	// Origin records who created the grant: OriginAPI for the Management
	// API (and the console), empty for the seed or zeroauthy itself. The
	// seed never touches API-created grants.
	Origin string

	// OrganizationUsage governs explicit M2M organization policy; empty defaults deny.
	OrganizationUsage    string // deny, allow, require
	AllowAnyOrganization bool
	// DefaultFor is GrantDefaultForThirdParty on a default grant, whose
	// ClientID is empty (Plan 41b); empty otherwise.
	DefaultFor string
}

// GrantDefaultForThirdParty marks a client grant that applies to every
// third-party client without its own grant (Auth0's default_for).
const GrantDefaultForThirdParty = "third_party_clients"

// ExplicitGrantScopes are scopes a grant holds only when it names them:
// AllowAllScopes never implies them, so registering one grants it to no
// existing client (Plan 24: upstream identity tokens).
var ExplicitGrantScopes = []string{"read:user_idp_tokens"}

// EffectiveScopes returns the scopes the grant allows for an API that
// defines defined: every defined scope but ExplicitGrantScopes for
// AllowAllScopes, else Scopes.
func (g *ClientGrant) EffectiveScopes(defined []Scope) []string {
	if !g.AllowAllScopes {
		return g.Scopes
	}
	out := make([]string, 0, len(defined))
	for _, s := range defined {
		if !slices.Contains(ExplicitGrantScopes, s.Value) {
			out = append(out, s.Value)
		}
	}
	return out
}

// ClientGrantFilter narrows ClientGrants.List; an empty field matches all.
type ClientGrantFilter struct {
	ClientID    string
	Audience    string
	SubjectType string
	// ID keeps only the grant with this ID: a lookup by ID.
	ID string
	// AfterID keeps only grants whose ID sorts after it in byte order: the
	// cursor of checkpoint paging.
	AfterID string
	// DefaultFor keeps only default grants for this group (Plan 41b).
	DefaultFor string
}

// Page selects a window of an ordered list: Offset rows are skipped and at
// most Limit are returned. Limit 0 means no limit.
type Page struct {
	Offset int
	Limit  int
	// SkipTotal lets a store skip counting every match, which costs as much
	// as the search; List then returns total 0. Stores may ignore it.
	SkipTotal bool
}

// UserGrant records the scopes a user consented to for a client and an
// audience (Auth0's user grants).
type UserGrant struct {
	TenantID  string
	ID        string
	ClientID  string
	UserID    string
	Audience  string // an API identifier, or https://{domain}/userinfo
	Scopes    []string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// KeyStatus is a signing key's place in the rotation lifecycle:
// next → current → previous → revoked.
type KeyStatus string

const (
	KeyNext     KeyStatus = "next"     // published in JWKS, not yet signing
	KeyCurrent  KeyStatus = "current"  // signs new tokens
	KeyPrevious KeyStatus = "previous" // published so recent tokens still verify
	KeyRevoked  KeyStatus = "revoked"  // kept for audit, not published
)

// SigningKey is a tenant's token signing key pair.
type SigningKey struct {
	TenantID string
	KID      string
	Alg      string
	Status   KeyStatus
	// PrivateKey is the envelope-encrypted private key (see internal/keys).
	// Drivers store it opaquely and never see plaintext key material.
	PrivateKey []byte
	// PublicJWK is the public key as a JSON Web Key.
	PublicJWK []byte
	// CertificateDER is the stable, public X.509 representation of this key.
	// It is backfilled without changing the signing identity.
	CertificateDER []byte
	CreatedAt      time.Time
	// Lifecycle timestamps remain nil when a reliable historical value is absent.
	CurrentSince *time.Time
	CurrentUntil *time.Time
	RevokedAt    *time.Time
}

// Branding customizes the hosted login pages.
type Branding struct {
	LogoURL      string // https URL, shown above the form
	PrimaryColor string // "#rrggbb"
}

// StrategyDatabase is the strategy of zeroauthy-managed username/password
// connections.
const StrategyDatabase = "auth0"

// Values of PasswordComplexity.CharacterTypes.
const (
	CharacterTypeUppercase = "uppercase"
	CharacterTypeLowercase = "lowercase"
	CharacterTypeNumber    = "number"
	CharacterTypeSpecial   = "special"
)

// CharacterTypes lists the four kinds of character a password can be
// required to contain.
var CharacterTypes = []string{CharacterTypeUppercase, CharacterTypeLowercase, CharacterTypeNumber, CharacterTypeSpecial}

// Values of PasswordComplexity.CharacterTypeRule.
const (
	CharacterTypeRuleAll         = "all"
	CharacterTypeRuleThreeOfFour = "three_of_four"
)

// Values of PasswordComplexity.IdenticalCharacters and SequentialCharacters.
const (
	PasswordAllow = "allow"
	PasswordBlock = "block"
)

// Values of PasswordComplexity.MaxLengthExceeded.
const (
	MaxLengthError    = "error"
	MaxLengthTruncate = "truncate"
)

// Values of PasswordDictionary.Default.
const (
	DictionaryEn10k  = "en_10k"
	DictionaryEn100k = "en_100k"
)

// PasswordComplexity is the complexity half of a connection's password
// options (Auth0's password_options.complexity). The zero value of every
// string field means the default named below; the store keeps what it is
// given.
type PasswordComplexity struct {
	MinLength int // zero means 8, zeroauthy's long-standing default
	// CharacterTypes lists the kinds a password must contain: any of
	// CharacterTypeUppercase, CharacterTypeLowercase, CharacterTypeNumber
	// and CharacterTypeSpecial.
	CharacterTypes []string
	// CharacterTypeRule is CharacterTypeRuleAll (every listed type; the
	// default) or CharacterTypeRuleThreeOfFour (at least three of the four
	// types, with all four listed).
	CharacterTypeRule string
	// IdenticalCharacters and SequentialCharacters are PasswordAllow (the
	// default) or PasswordBlock.
	IdenticalCharacters, SequentialCharacters string
	// MaxLengthExceeded is MaxLengthError (the default) or
	// MaxLengthTruncate.
	MaxLengthExceeded string
	// MinCharacterClasses is a zeroauthy extension that keeps the seed's
	// require_character_classes of 1 or 2: a password must contain at least
	// this many of the four kinds of character, whichever they are.
	// Auth0's model has no such rule. Zero means none; 3 and 4 are
	// expressed with CharacterTypes and CharacterTypeRule instead.
	MinCharacterClasses int
}

// LegacyComplexity converts the seed's password_policy (a minimum length and
// a number of required character classes, 0-4) into PasswordComplexity: 4
// classes are all four types, 3 are three of the four, 1 and 2 use
// MinCharacterClasses. Migration 0013 applies the same mapping to stored
// connections.
func LegacyComplexity(minLength, classes int) PasswordComplexity {
	c := PasswordComplexity{MinLength: minLength}
	switch {
	case classes >= 4:
		c.CharacterTypes = slices.Clone(CharacterTypes)
		c.CharacterTypeRule = CharacterTypeRuleAll
	case classes == 3:
		c.CharacterTypes = slices.Clone(CharacterTypes)
		c.CharacterTypeRule = CharacterTypeRuleThreeOfFour
	case classes > 0:
		c.MinCharacterClasses = classes
	}
	return c
}

// PasswordHistory is the history rule of a connection's password options:
// when Active, a new password must differ from the user's last Size.
type PasswordHistory struct {
	Active bool
	Size   int
}

// PasswordDictionary is the dictionary rule: when Active, a password found in
// the Default list (DictionaryEn10k or DictionaryEn100k) or in Custom is
// refused.
type PasswordDictionary struct {
	Active  bool
	Default string
	Custom  []string
}

// PasswordProfileData is the personal data rule: when Active, a password
// containing the value of one of BlockedFields is refused.
type PasswordProfileData struct {
	Active        bool
	BlockedFields []string
}

// PasswordOptions constrains passwords on a database connection (Auth0's
// password_options).
type PasswordOptions struct {
	Complexity  PasswordComplexity
	History     PasswordHistory
	Dictionary  PasswordDictionary
	ProfileData PasswordProfileData
}

// Connection is a source of user identities for a tenant.
type Connection struct {
	TenantID         string
	ID               string
	Name             string // unique per tenant, e.g. "Username-Password-Authentication"
	Strategy         string
	EnabledClients   []string
	DisableSignup    bool
	RequiresUsername bool
	PasswordOptions  PasswordOptions
	// BruteForceProtection switches the login throttle for the connection.
	BruteForceProtection bool
	// UsernameMin and UsernameMax bound usernames on the connection
	// (Auth0's options.validation.username); zero means no limit was set.
	UsernameMin, UsernameMax int
	// Origin records who created the connection: OriginAPI for the
	// Management API (and the console), empty for the seed or zeroauthy
	// itself. The seed never touches API-created connections.
	Origin string
	// Extra holds the options zeroauthy stores but does not interpret
	// (Auth0's unknown option keys): a JSON object, any depth. Nil means
	// none. Numbers come back as float64.
	Extra     map[string]any
	CreatedAt time.Time

	// EnabledDatabaseCustomization makes the connection use CustomScripts
	// (Auth0's custom database). ImportMode copies users into zeroauthy on
	// their first successful login.
	EnabledDatabaseCustomization bool
	ImportMode                   bool
	CustomScripts                map[string]string // ScriptNames -> JS source
	// ConfigurationSealed is the envelope-sealed JSON object of the
	// connection's configuration settings (keys.SealConnectionConfig).
	ConfigurationSealed   []byte
	SetUserRootAttributes string // RootAttributes*; empty means on_each_login
	// IsDomainConnection marks a domain-level connection (Auth0's
	// is_domain_connection).
	IsDomainConnection bool
	// FederationRevision increases monotonically with every effective
	// authentication-configuration change of a federated connection;
	// pending attempts of an older revision are rejected.
	FederationRevision int64
	// FederationSecretsSealed is the sealed provider credentials of a
	// federated connection (federation.SealCredentials); never plaintext.
	FederationSecretsSealed []byte
}

// ConnectionFilter narrows Connections.List. An empty Name matches all; Name
// is an exact, case-sensitive match. Strategies, when not empty, keeps the
// connections whose Strategy is any of them.
type ConnectionFilter struct {
	Name       string
	Strategies []string
}

// Custom database script names.
const (
	ScriptLogin          = "login"
	ScriptGetUser        = "get_user"
	ScriptCreate         = "create"
	ScriptVerify         = "verify"
	ScriptChangePassword = "change_password"
	ScriptDelete         = "delete"
	ScriptChangeEmail    = "change_email"
)

// ScriptNames lists every custom database script name Auth0 defines.
var ScriptNames = []string{ScriptLogin, ScriptGetUser, ScriptCreate, ScriptVerify,
	ScriptChangePassword, ScriptDelete, ScriptChangeEmail}

// Values for Connection.SetUserRootAttributes.
const (
	RootAttributesOnEachLogin  = "on_each_login" // default (empty means this)
	RootAttributesOnFirstLogin = "on_first_login"
)

// Identity links a user to a connection.
type Identity struct {
	Connection   string
	Provider     string // the connection strategy, e.g. "auth0"
	UserID       string // ID within the provider (User.UserID without "provider|")
	PasswordHash string // argon2id PHC string; database connections only
	// ImportedHash is the canonical JSON of a passhash.Spec: a hash another
	// system made, imported with the user and upgraded to PasswordHash at
	// the first successful login. The store keeps it opaque. At most one of
	// PasswordHash and ImportedHash is non-empty.
	ImportedHash string `json:",omitempty"`
	// ProfileData is set on a linked (secondary) identity only, and nil on
	// the user's own: what the identity's user had when it was linked,
	// "email" (string) and "email_verified" (bool), and "username" when it
	// had one (D-0043). A linked identity logs in with these, not with the
	// user's root email and username.
	ProfileData map[string]any `json:",omitempty"`
	// ProviderData is provider-owned identity metadata, independent of Linked.
	ProviderData map[string]any `json:",omitempty"`
}

// Linked reports whether id is a linked (secondary) identity.
func (id *Identity) Linked() bool { return id.ProfileData != nil }

// ProfileString returns ProfileData[k] when it is a string, or "".
func (id *Identity) ProfileString(k string) string {
	s, _ := id.ProfileData[k].(string)
	return s
}

// OwnIdentity returns u's own (not linked) identity: the one its UserID
// names, or else its first identity that is not linked; nil if none.
func (u *User) OwnIdentity() *Identity {
	var first *Identity
	for i := range u.Identities {
		id := &u.Identities[i]
		if id.Linked() {
			continue
		}
		if id.Provider+"|"+id.UserID == u.UserID {
			return id
		}
		if first == nil {
			first = id
		}
	}
	return first
}

// OwnIdentityOn returns u's own (not linked) identity on connection, or nil.
// Writes that name a connection (a password hash, an email change) target
// this identity; a linked identity on the connection is never chosen.
func (u *User) OwnIdentityOn(connection string) *Identity {
	for i := range u.Identities {
		if id := &u.Identities[i]; id.Connection == connection && !id.Linked() {
			return id
		}
	}
	return nil
}

// ConnectionDeleteEffect says what deleting connection does to u: delete
// is true when u's own identity is on it (the user goes, with everything
// that names it), and strip is true when only linked identities of u are on
// it (they are removed and the user stays, D-0043).
func (u *User) ConnectionDeleteEffect(connection string) (del, strip bool) {
	for i := range u.Identities {
		id := &u.Identities[i]
		if id.Connection != connection {
			continue
		}
		if !id.Linked() {
			return true, false
		}
		strip = true
	}
	return false, strip
}

// WithoutLinkedOn removes u's linked identities on connection.
func (u *User) WithoutLinkedOn(connection string) {
	u.Identities = slices.DeleteFunc(u.Identities, func(id Identity) bool { return id.Linked() && id.Connection == connection })
}

// LoginKey is one way a user is found at login: a value of kind "email" or
// "username" on a connection.
type LoginKey struct{ Connection, Kind, Value string }

// IdentityLogin returns the email and username that log in through id, one
// of u's identities: a linked identity's ProfileData values, otherwise u's
// own Email and Username.
func (u *User) IdentityLogin(id *Identity) (email, username string) {
	if id.Linked() {
		return id.ProfileString("email"), id.ProfileString("username")
	}
	return u.Email, u.Username
}

// LoginKeys returns every non-empty login of u's identities, sorted and
// without duplicates. Users.FindByLogin and the uniqueness rules of Create
// and Update work on these.
func (u *User) LoginKeys() []LoginKey {
	var out []LoginKey
	for i := range u.Identities {
		id := &u.Identities[i]
		if IsFederatedProvider(id.Provider) {
			// Federated identities are unique by the identity index, never
			// by email or username (Plan 24).
			continue
		}
		email, username := u.IdentityLogin(id)
		for _, k := range [...]LoginKey{{id.Connection, "email", email}, {id.Connection, "username", username}} {
			if k.Value != "" {
				out = append(out, k)
			}
		}
	}
	slices.SortFunc(out, func(a, b LoginKey) int {
		if a.Connection != b.Connection {
			return strings.Compare(a.Connection, b.Connection)
		}
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(a.Value, b.Value)
	})
	return slices.Compact(out)
}

// IdentityByLogin returns u's identity on connection that login (an email or
// username) logs in through, preferring u's own identity, or nil.
func (u *User) IdentityByLogin(connection, login string) *Identity {
	var found *Identity
	for i := range u.Identities {
		id := &u.Identities[i]
		if id.Connection != connection || login == "" {
			continue
		}
		if email, username := u.IdentityLogin(id); email == login || username == login {
			if !id.Linked() {
				return id
			}
			if found == nil {
				found = id
			}
		}
	}
	return found
}

// User is a person in a tenant. Email and Username are stored lowercase.
type User struct {
	RememberBrowserEpoch int
	TenantID             string
	UserID               string // "<provider>|<id>", e.g. "auth0|65f0c2..."
	Email                string
	EmailVerified        bool
	Username             string
	Name                 string
	Nickname             string
	Picture              string
	GivenName            string
	FamilyName           string
	// UserMetadata is free-form, user-editable JSON (maps, slices, scalars).
	UserMetadata map[string]any
	// AppMetadata is free-form JSON that users cannot edit.
	AppMetadata map[string]any
	Blocked     bool
	Identities  []Identity
	// PhoneNumber and PhoneVerified are profile fields, set through Update.
	PhoneNumber   string
	PhoneVerified bool
	// PhoneNormalized is the E.164 form of PhoneNumber, set by user write
	// paths only when it normalizes; empty otherwise. Existing rows are never
	// rewritten in bulk.
	PhoneNormalized   string
	LastLogin         *time.Time
	LastPasswordReset *time.Time
	// LastIP is the client IP of the last login. Only RecordLogin sets it;
	// Update keeps the stored value.
	LastIP      string
	LoginsCount int
	// Version is store-maintained and starts at 0. Callers never set it:
	// Create stores 0 and Update keeps the stored value, except that Update
	// adds one when Blocked goes from false to true or Email changes.
	// SetPasswordHash, SetPasswordHashIfEmpty and BumpVersion add one too.
	// Tokens issued at one version stop being accepted once it moves on.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// LoginSession is a browser's authenticated session with a tenant.
type LoginSession struct {
	// UserinfoClaims stores bounded Action ID-token claims JSON per client.
	UserinfoClaims map[string]string
	// ClientOrganizations binds each participant to its latest validated organization.
	// An empty value denotes a non-organization authorization.
	ClientOrganizations map[string]string
	// SAMLParticipants are the SAML service providers this session answered
	// (Plan 37a single logout), one per client, latest last.
	SAMLParticipants []SAMLParticipant
	Metadata         map[string]string
	MFAAt            time.Time
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin string
	// CookieMode is persisted at creation; later tenant edits do not change it.
	CookieMode      string
	TenantID        string
	ID              string // public identifier, used as the ID token "sid" claim
	TokenHash       string // secrets.HashToken of the session cookie value
	UserID          string
	Connection      string
	AuthenticatedAt time.Time
	ClientIDs       []string // clients that received tokens through this session
	// AuthMethods are the authentications the session performed, in order
	// (Plan 33b; nil for sessions created before it).
	AuthMethods   []AuthMethod
	ExpiresAt     time.Time
	IdleExpiresAt time.Time
	CreatedAt     time.Time
	// UpdatedAt and LastInteractedAt are the creation time until the
	// session is touched; Touch sets both to its time.
	UpdatedAt        time.Time
	LastInteractedAt time.Time
	// InitialIP and InitialUserAgent are those of the request that created
	// the session; LastIP and LastUserAgent those of the latest touch. There
	// is no ASN data (D-0043).
	InitialIP        string
	InitialUserAgent string
	LastIP           string
	LastUserAgent    string
}

// Internal AuthTransaction.Params keys shared by authorization and federation.
const (
	TxnParamFlow  = "za_flow"
	TxnFlowDevice = "device"
	TxnFlowCIBA   = "ciba"
	// TxnParamOrgID holds the organization resolved at /authorize or PAR,
	// and TxnParamOrgMode how the request uses organizations (D-0055).
	TxnParamOrgID = "za_org_id"
	// TxnParamSAML holds the SAML IdP binding of a samlp transaction (Plan 37a).
	TxnParamSAML    = "za_saml"
	TxnParamOrgMode = "za_org_mode"
)

// AuthTransaction holds an /authorize request while the user logs in.
type AuthTransaction struct {
	DPoPJKT string
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin      string
	HostedState HostedLoginState
	TenantID    string
	ID          string // the "state" of the hosted login pages
	CookieHash  string // secrets.HashToken of the za_txn_<ID> cookie value
	CSRFToken   string
	ClientID    string
	Params      map[string]string // the validated authorize request
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// AuthCode is an issued authorization code.
type AuthCode struct {
	UserInfoClaims string // Authorized session-derived UserInfo claim names.
	ACR            string
	DPoPJKT        string
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin              string
	TenantID            string
	CodeHash            string // secrets.HashToken of the code
	ClientID            string
	RedirectURI         string
	UserID              string
	SessionID           string
	Scopes              []string
	Audience            string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	AuthTime            time.Time
	MFAAt               time.Time // Session proof at issue; zero (including legacy codes) omits ID token amr.
	ExpiresAt           time.Time
	CreatedAt           time.Time
	UsedAt              *time.Time
	ReplayedAt          *time.Time // first presentation after UsedAt; see AuthCodes.Consume
	// ActionEffects are the post-login flow's effects, sealed by the server
	// (bound to the tenant and code); nil when no Action ran. Stores keep
	// the bytes opaque and exact.
	ActionEffects []byte
	// OrganizationID is the organization the authorization was bound to;
	// empty for non-organization codes.
	OrganizationID string
	// OrganizationConnectionID pins the authenticated connection through code exchange
	// and refresh, even after the browser session has expired or been removed.
	OrganizationConnectionID string
}

// PushedAuthRequest is an authorization request pushed to /oauth/par
// (RFC 9126). The /authorize request that names it uses it once.
type PushedAuthRequest struct {
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin   string
	TenantID string
	// IDHash is secrets.HashToken of the opaque part of the request_uri.
	IDHash   string
	ClientID string
	// Params is the validated request, including kept ext-* parameters.
	Params    map[string]string
	ExpiresAt time.Time
	CreatedAt time.Time
	UsedAt    *time.Time
	// Signed is true when the pushed request carried a verified signed
	// request object (JAR).
	Signed bool
}

// DeviceCodeStatus is where a device authorization request is in its life.
type DeviceCodeStatus string

const (
	DeviceCodePending  DeviceCodeStatus = "pending"
	DeviceCodeApproved DeviceCodeStatus = "approved"
	DeviceCodeDenied   DeviceCodeStatus = "denied"
	DeviceCodeConsumed DeviceCodeStatus = "consumed"
)

// DeviceCode is a device authorization request (RFC 8628).
type DeviceCode struct {
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin         string
	TenantID       string
	DeviceCodeHash string // secrets.HashToken(device_code)
	UserCodeHash   string // secrets.HashToken(devicecode.Normalize(user_code))
	ClientID       string
	Scopes         []string // requested
	Audience       string   // resolved audience; "" for none
	Status         DeviceCodeStatus
	UserID         string   // set by Decide(approved)
	GrantedScopes  []string // set by Decide(approved)
	// ActionEffects are the post-login flow's sealed effects, set by
	// Decide(approved); nil when no Action ran. Opaque to stores.
	ActionEffects []byte
	// LastPolledAt is the last poll that was not answered slow_down.
	LastPolledAt      *time.Time
	ExpiredReportedAt *time.Time
	ExpiresAt         time.Time
	CreatedAt         time.Time
}

// DeviceDecision is the user's answer to a device code. Device tokens are
// not bound to the browser session: Auth0's device ID tokens carry no sid
// and no auth_time (observations/device-flow.md), so no session ID or auth
// time is recorded.
type DeviceDecision struct {
	Status        DeviceCodeStatus // DeviceCodeApproved or DeviceCodeDenied
	UserID        string
	GrantedScopes []string
	ActionEffects []byte // sealed post-login effects (approved only)
}

// DevicePollOutcome is how the token endpoint answers one poll.
type DevicePollOutcome string

const (
	PollPending  DevicePollOutcome = "pending"   // authorization_pending
	PollSlowDown DevicePollOutcome = "slow_down" // too soon after the last accepted poll
	PollApproved DevicePollOutcome = "approved"  // this poll consumed an approved code: issue tokens
	PollDenied   DevicePollOutcome = "denied"    // this poll consumed a denied code: access_denied once
	PollExpired  DevicePollOutcome = "expired"   // first poll after expiry: expired_token
	PollInvalid  DevicePollOutcome = "invalid"   // consumed, or expired and already reported
)

// MinPollGap is the shortest gap between accepted polls (Auth0 never
// answered slow_down to polls 1 s apart).
const MinPollGap = time.Second

// DevicePoll is the outcome of one poll. Code is the record after the poll.
type DevicePoll struct {
	Code    *DeviceCode
	Outcome DevicePollOutcome
}

// RefreshToken is an issued refresh token. A token and the tokens issued
// by rotating it form a family that shares FamilyID; reuse of a rotated
// token revokes the whole family.
type RefreshToken struct {
	UserInfoClaims    string // Preserved target-specific session claims.
	ACR               string
	DPoPJKT, ParentID string
	Access            string // "offline" (including legacy empty values) or "online"
	Metadata          map[string]string
	Device            *RefreshTokenDevice
	LastExchangedAt   *time.Time
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin    string
	TenantID  string
	ID        string // public identifier, used in logs
	TokenHash string // secrets.HashToken of the token
	FamilyID  string
	ClientID  string
	UserID    string
	SessionID string // the login session the family started in ("sid")
	Scopes    []string
	Audience  string    // API identifier; empty when the token is for /userinfo only
	AuthTime  time.Time // when the user authenticated; ID tokens carry it
	Rotating  bool
	// ExpiresAt is the family's absolute expiry. Zero means never.
	ExpiresAt time.Time
	// IdleExpiresAt is this token's inactivity expiry. Zero means never.
	IdleExpiresAt time.Time
	// RotatedAt is when the token was first exchanged for a successor.
	RotatedAt *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
	// OrganizationID is the organization the family was issued for; empty
	// for non-organization tokens.
	OrganizationID string
	// OrganizationConnectionID pins the authenticated connection through code exchange
	// and refresh, even after the browser session has expired or been removed.
	OrganizationConnectionID string
}

// RefreshTokenDevice records issue and exchange device details.
type RefreshTokenDevice struct{ InitialIP, InitialASN, InitialUserAgent, LastIP, LastASN, LastUserAgent string }

// MRRTPolicy grants refresh access to the listed scopes at another audience.
type MRRTPolicy struct {
	Audience string
	Scope    []string
}

// CloneMRRTPolicies preserves the distinction between null and an empty list.
func CloneMRRTPolicies(policies []MRRTPolicy) []MRRTPolicy {
	out := slices.Clone(policies)
	for i := range out {
		out[i].Scope = slices.Clone(out[i].Scope)
	}
	return out
}

// RefreshTokenPolicy configures the refresh tokens issued to a client.
// Field meanings follow Auth0's public application settings.
type RefreshTokenPolicy struct {
	Policies []MRRTPolicy
	// Rotating issues a new refresh token on every exchange; presenting a
	// rotated token again (after Leeway) revokes its whole family.
	Rotating bool
	// Leeway is how many seconds after its first rotation a token may still
	// be exchanged, for clients that retry. Zero means no reuse at all.
	Leeway int
	// Expiring false means the tokens never expire.
	Expiring bool
	// TokenLifetime is the family's absolute lifetime in seconds; zero means
	// the default (31557600) when Expiring.
	TokenLifetime int
	// IdleTokenLifetime is the inactivity lifetime in seconds; zero means
	// the default (2592000) when Expiring.
	IdleTokenLifetime int
}

// CustomText holds a tenant's text overrides, shaped like Auth0's
// documented prompt custom text: prompt → language → screen → key → text.
type CustomText map[string]map[string]map[string]map[string]string

// Clone returns a deep copy of ct; a nil map stays nil.
func (ct CustomText) Clone() CustomText {
	if ct == nil {
		return nil
	}
	out := make(CustomText, len(ct))
	for p, langs := range ct {
		out[p] = make(map[string]map[string]map[string]string, len(langs))
		for l, screens := range langs {
			out[p][l] = make(map[string]map[string]string, len(screens))
			for s, keys := range screens {
				out[p][l][s] = maps.Clone(keys)
			}
		}
	}
	return out
}

// PasswordResetTicket is an issued password-reset link. Only the hash of
// the ticket token is stored.
type PasswordResetTicket struct {
	// OrganizationID preserves the validated organization for reset delivery and resume.
	OrganizationID     string
	ChallengePassedAt  *time.Time
	ChallengeResultURL string
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin     string
	TenantID   string
	ID         string
	TokenHash  string // secrets.HashToken of the ticket token
	UserID     string
	Connection string
	ClientID   string
	// Lang is the UI language chosen when the ticket was requested.
	Lang string
	// ResultURL, when set, is where the page sends the user after the
	// password is reset. IncludeEmailInRedirect adds the user's email to
	// that redirect. MarkEmailVerified sets email_verified when the ticket
	// is used.
	ResultURL              string
	IncludeEmailInRedirect bool
	MarkEmailVerified      bool
	ExpiresAt              time.Time
	UsedAt                 *time.Time
	CreatedAt              time.Time
}

// EmailVerificationTicket is an issued email verification link (Auth0's
// email verification ticket).
type EmailVerificationTicket struct {
	// OrganizationID binds the ticket to an organization for presentation.
	OrganizationID string
	// Origin pins the browser issuer/host; legacy empty values mean canonical origin.
	Origin     string
	TenantID   string
	ID         string
	TokenHash  string // secrets.HashToken of the ticket token
	UserID     string
	Connection string
	ClientID   string
	// ResultURL, when set, is where the page sends the user afterwards;
	// IncludeEmailInRedirect adds the user's email to that redirect.
	ResultURL              string
	IncludeEmailInRedirect bool
	// Email is the user's email (lowercase) when the ticket was issued.
	// The ticket verifies only that address: if the user's email has
	// changed since, it no longer verifies anything.
	Email string
	// Lang is the UI language chosen when the ticket was requested.
	Lang      string
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}

// UserGrantFilter narrows UserGrants.List. An empty field matches all; the
// fields are exact, case-sensitive matches.
type UserGrantFilter struct {
	UserID   string
	ClientID string
	Audience string
}

// ClientCursor is an exclusive position in creation-time/client-ID order.
type ClientCursor struct {
	CreatedAt time.Time
	ClientID  string
}

// ClientFilter narrows Clients.List. AppTypes, when not empty, keeps the
// clients whose AppType is any of them; IsFirstParty, when not nil, keeps
// the clients with that IsFirstParty.
type ClientFilter struct {
	After *ClientCursor
	// Query is the bounded client Lucene query.
	Query        string
	AppTypes     []string
	IsFirstParty *bool
	// Alias keeps the client whose client_aliases contain it (Plan 37b).
	Alias string
	// ExternalClientID keeps the client registered with this Client ID
	// Metadata Document URL (Plan 41b).
	ExternalClientID string
}

// JobType is the kind of a Management API job.
type JobType string

// The job types, as Auth0 names them.
const (
	JobUsersImport       JobType = "users_import"
	JobUsersExport       JobType = "users_export"
	JobVerificationEmail JobType = "verification_email"
)

// JobStatus is where a job is in its life.
type JobStatus string

// The job statuses, as Auth0 names them.
const (
	JobPending    JobStatus = "pending"
	JobProcessing JobStatus = "processing"
	JobCompleted  JobStatus = "completed"
	JobFailed     JobStatus = "failed"
)

// JobMaxAttempts is how many times a job is claimed: a job whose worker
// stopped (its lease ran out) is claimed again once, and failed when its
// second worker stops too.
const JobMaxAttempts = 2

// JobMaxChunk is the largest export file chunk AppendFile takes.
const JobMaxChunk = 1 << 20

// JobMaxRuntime is how long a job may run, from its first claim, before the
// sweeper fails it.
const JobMaxRuntime = 2 * time.Hour

// Status details the store gives the jobs it fails itself.
const (
	JobDetailTimedOut   = "Job timed out"
	JobDetailWorkerLost = "Job failed after its worker stopped twice"
)

// JobSummary counts the records of an import.
type JobSummary struct {
	Failed, Updated, Inserted, Total int
}

// Job is a Management API job: a bulk user import or export, or a
// verification email run. Workers claim jobs with a lease and renew it
// while they work.
type Job struct {
	TenantID, ID string
	Type         JobType
	Status       JobStatus
	// ConnectionID, Connection (the name) and ExternalID are as the
	// request gave them or the handler resolved them.
	ConnectionID, Connection, ExternalID string
	// Params are the request's options, as the handler stored them (JSON
	// values only). Verification-email jobs also store the selected origin in
	// Params["selected_origin"] (string); empty/absent means canonical origin.
	Params map[string]any
	// Input is the import file (at most 512000 bytes); nil for other types.
	// Finish clears it.
	Input []byte
	// Progress is the number of records committed so far.
	Progress      int
	Summary       JobSummary
	StatusDetails string
	// Attempts counts the claims; LeaseOwner and LeaseUntil name the
	// worker that holds the job and until when (empty and zero when none).
	// FirstClaimedAt is the first claim's time (zero before it).
	Attempts       int
	LeaseOwner     string
	LeaseUntil     time.Time
	FirstClaimedAt time.Time
	// UpdatedAt moves when the job is claimed and when it finishes.
	CreatedAt, UpdatedAt, ExpiresAt time.Time
	// FileSize is the number of bytes of the export file written so far.
	FileSize int64
}

// JobErrorItem is one problem with one record, as Auth0's job error
// details list them.
type JobErrorItem struct{ Code, Message, Path string }

// JobError is the failure of one record of an import. Index is the
// record's position in the file, starting at 0. User is the record with its
// secrets already masked: a JSON value, which is an object
// (map[string]any) unless the file held something else there (J2: a
// number, a string, null as nil).
type JobError struct {
	Index  int
	User   any
	Errors []JobErrorItem
}

// CloneSettings deep-copies JSON-like settings while preserving explicit empty
// arrays and native numeric representations.
func CloneSettings(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneSetting(v)
	}
	return out
}
func cloneSetting(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return CloneSettings(x)
	case []any:
		if x == nil {
			return []any(nil)
		}
		a := make([]any, len(x))
		for i, e := range x {
			a[i] = cloneSetting(e)
		}
		return a
	case []string:
		return slices.Clone(x)
	default:
		return v
	}
}

// Clone returns a copy owning all nested mutable state.
func (t *Tenant) Clone() *Tenant {
	if t == nil {
		return nil
	}
	c := *t
	if t.DefaultTokenQuota != nil {
		q := *t.DefaultTokenQuota
		if q.Clients != nil {
			clients := *q.Clients
			q.Clients = &clients
		}
		if q.Organizations != nil {
			organizations := *q.Organizations
			q.Organizations = &organizations
		}
		c.DefaultTokenQuota = &q
	}
	c.Domains = slices.Clone(t.Domains)
	c.AllowedLogoutURLs = slices.Clone(t.AllowedLogoutURLs)
	c.EnabledLocales = slices.Clone(t.EnabledLocales)
	c.CustomText = t.CustomText.Clone()
	c.SettingsExtra = CloneSettings(t.SettingsExtra)
	c.SettingsPresence = maps.Clone(t.SettingsPresence)
	c.ProtectionSettings = t.ProtectionSettings.Clone()
	c.DomainRPIDs = maps.Clone(t.DomainRPIDs)
	return &c
}

// Clone returns a policy whose slices and open provider maps are independent.
func (p ProtectionSettings) Clone() ProtectionSettings {
	p.BruteForce.Shields = slices.Clone(p.BruteForce.Shields)
	p.BruteForce.Allowlist = slices.Clone(p.BruteForce.Allowlist)
	p.SuspiciousIP.Shields = slices.Clone(p.SuspiciousIP.Shields)
	p.SuspiciousIP.Allowlist = slices.Clone(p.SuspiciousIP.Allowlist)
	p.BreachedPassword.Shields = slices.Clone(p.BreachedPassword.Shields)
	p.BreachedPassword.AdminNotificationFrequency = slices.Clone(p.BreachedPassword.AdminNotificationFrequency)
	p.BreachedPassword.Stage.PreUserRegistration.Shields = slices.Clone(p.BreachedPassword.Stage.PreUserRegistration.Shields)
	p.BreachedPassword.Stage.PreChangePassword.Shields = slices.Clone(p.BreachedPassword.Stage.PreChangePassword.Shields)
	p.Bot.Allowlist = slices.Clone(p.Bot.Allowlist)
	p.CAPTCHA.SimpleCaptcha = CloneSettings(p.CAPTCHA.SimpleCaptcha)
	return p
}

// ValidSuccessor binds the stored owner and proof key. Legacy empty origins
// can acquire their canonical origin after the OAuth handler verifies it.
func (old *RefreshToken) ValidSuccessor(next *RefreshToken) bool {
	return next != nil && old.TenantID == next.TenantID && old.ClientID == next.ClientID &&
		old.UserID == next.UserID && old.Audience == next.Audience && old.SessionID == next.SessionID &&
		old.OrganizationID == next.OrganizationID && old.OrganizationConnectionID == next.OrganizationConnectionID &&
		(old.Origin == "" || old.Origin == next.Origin) && old.DPoPJKT == next.DPoPJKT &&
		(next.Access == old.Access || old.Access == "offline" && next.Access == "")
}
