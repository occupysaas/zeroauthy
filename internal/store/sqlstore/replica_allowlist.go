package sqlstore

// replicaAllowList names every method ("receiver.Method") whose reads may
// go to the read replica, via readRow/readQuery or by passing them on.
// A read reaches the replica only when the caller also opted in with
// store.WithReplicaReads, outside a transaction (replica.go).
// TestReplicaAllowListMatchesCode keeps this list equal to the code.
var replicaAllowList = []string{
	"tenants.GetByName",               // tenant resolver: system tenant
	"tenants.GetByDomain",             // tenant resolver: every request's host
	"clients.Get",                     // /authorize, hosted login, logout (not client authentication)
	"connections.GetByName",           // /authorize connection parameter
	"connections.List",                // hosted login provider buttons
	"resourceServers.GetByIdentifier", // audience lookup at /authorize and /oauth/token
	"hostedLogins.Get",                // hosted login branding, prompts, texts, template
	"promptRenderings.Get",            // hosted login screen rendering
	"signingKeys.List",                // JWKS publication
	"customSigningKeys.Get",           // JWKS publication of custom keys
	"logs.SearchLogs",                 // Management log search (eventually consistent at Auth0)
	"logs.searchLogsByBody",           // the SearchLogs path without a sort field
	"users.List",                      // Management user search (eventually consistent at Auth0)
}

// replicaDenyList names receivers, or receiver.Method entries, that must
// never read the replica: credentials, sessions, tokens, codes, MFA,
// protection and quota state, jobs and leases, and the state behind
// authorization decisions. Users are denied except their List (search).
var replicaDenyList = []string{
	"authCodes", "authTransactions", "clientCredentials", "clientGrants", "deviceCodes", "dpopProofs",
	"events", "jobs", "mfa", "operators", "passwordHistories",
	"phoneRepo", "protection", "pushedAuthRequests", "rbac", "refreshTokens", "resetTickets", "sessions",
	"tokenQuotas", "userGrants", "verifyTickets", "webauthnRepo", "actionsRepo",
	"logs.LogsAfter", "logs.LatestLogs", "logs.checkpoint",
	"users.Get",
}
