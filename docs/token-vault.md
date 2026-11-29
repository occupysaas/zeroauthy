# Token Vault

Token Vault keeps the tokens of a user's accounts at other providers
(Google, Microsoft, GitHub, an OIDC provider…) so your application can call
those providers' APIs on the user's behalf (Plan 43, D-0110). It follows
Auth0's Token Vault: the user connects an account through the My Account
API's connected-accounts routes, and your backend later exchanges a
zeroauthy token for the provider's access token.

Connected accounts are separate from login identities: connecting an
account never signs anyone in or links identities, and the tokens kept for
login (`identities[].access_token`) are a different store.

## Turn it on

1. **Connection.** Set `connected_accounts: {active: true}` on the
   connection (Management API `POST`/`PATCH /api/v2/connections`, the
   console's connection settings, or the seed's `connected_accounts`). It is
   accepted on `google-oauth2`, `windowslive`, `waad`, `oauth2`, `oidc`,
   `okta`, `github` and the OAuth 2.0 social providers, and refused (`400`)
   on `apple`, SAML, WS-Federation, AD/LDAP, OAuth 1.0a, database and
   passwordless connections. The connection must also be enabled for the
   application.
2. **My Account API.** [Activate it](my-account-api.md#activate-it) and give
   the application a client grant to `https://{host}/me/` with
   `create:me:connected_accounts`, `read:me:connected_accounts` and
   `delete:me:connected_accounts`.
3. **Application.** Only first-party applications may exchange. Add
   `urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token`
   to `grant_types` (console: Application → Advanced → Grant Types →
   **Token Vault**). Third-party applications cannot add it.

Turning `connected_accounts` off keeps the stored accounts but refuses
exchanges until it is turned on again.

## Connect an account

All calls carry a My Account access token for the signed-in user.

1. `POST /me/v1/connected-accounts/connect` with `connection`,
   `redirect_uri` (an allowed callback of the application), optional
   `state`, `scopes`, `authorization_params` and a PKCE `code_challenge`
   (`S256`). The answer is `201` with `auth_session`, `connect_uri`
   (`https://{host}/connect`), `connect_params.ticket` and `expires_in`
   (300 s).
2. Send the browser to `connect_uri?ticket=…`. zeroauthy redirects to the
   provider; Google is asked for `access_type=offline` and
   `prompt=consent` so it returns a refresh token.
3. The provider returns to `/login/callback`, and zeroauthy redirects to
   `redirect_uri?connect_code=…&state=…`, or `?error=…` when the user
   declined or the connection changed meanwhile.
4. `POST /me/v1/connected-accounts/complete` with `auth_session`,
   `connect_code`, `redirect_uri` and `code_verifier` (when a challenge was
   sent). The answer is `201` with the account (`id`, `connection`,
   `access_type: offline`, `scopes`, `created_at`); tokens are never
   returned. A connect session is used once.

Connecting the same upstream account again replaces its tokens and adds
the new scopes. An upstream account already connected to another user is
`409`.

`GET /me/v1/connected-accounts/accounts` lists the user's accounts (filter
with `connection`; `from`/`take` paging, `take` 1–20), `GET …/connections` lists the
connections the application may connect, and
`DELETE …/accounts/{id}` disconnects one.

## Exchange for the provider token

Your backend calls `POST /oauth/token`:

| Field | Value |
|---|---|
| `grant_type` | `urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token` |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:refresh_token` or `urn:ietf:params:oauth:token-type:access_token` |
| `subject_token` | the user's zeroauthy refresh token, or an access token for one of your APIs |
| `requested_token_type` | `http://auth0.com/oauth/token-type/federated-connection-access-token` |
| `connection` | the connection name |
| `login_hint` | optional: the upstream subject or email, when the user connected several accounts |
| `scope` | optional: must be a subset of the account's scopes |

The client authenticates as for any grant. A refresh-token subject must
belong to the client and not rotate (rotating tokens are refused with
`400 invalid_request` and not consumed). An access-token subject must be
issued to the client for an API other than the Management and My Account
APIs.

The answer carries the provider's `access_token`, `expires_in`, `scope` and
`issued_token_type`. When the stored token expires within 60 seconds
zeroauthy refreshes it first; concurrent exchanges on one server share a
single provider refresh. A provider refusing the refresh (`invalid_grant`)
marks the account unavailable until the user connects it again.

Errors: `401` (`unauthorized`) when no connected account matches or the
account is unavailable; `400 invalid_scope` for a wider scope;
`403 unauthorized_client` when the application may not use the grant.

## Disconnecting and deletion

Disconnecting an account, deleting its user or deleting its connection
removes the stored tokens and revokes the provider token (RFC 7009, the
provider's `revocation_endpoint`; Google's revocation endpoint) best
effort: a revocation failure is logged and does not block the deletion.
Providers without a revocation endpoint keep the token valid until it
expires.

Administrators can list a user's accounts with
`GET /api/v2/users/{id}/connected-accounts` (`read:users`; `take` defaults to 10,
and values up to 100 are accepted but capped at 20, as Auth0 documents), and the console shows them on the user's **Connected
accounts** tab (read only).

## Storage and security

Tokens are sealed with the tenant's key and bound to the tenant, the
connection and the upstream account, so a row copied elsewhere cannot be
opened. Storage plugins need the `token_vault.v1` capability. Tokens,
tickets, connect codes and verifiers are hidden from logs.

## Not included

`cross_app_access` is stored only. A Management route to disconnect
accounts, the Token Vault log event types (`seta`, `feta`,
`connected_accounts_*`) and a dedicated console switch for
`connected_accounts` are not built. Refreshing across several replicas can
race; the loser adopts the winner's token.

## Testing

`make e2e-token-vault` signs a user in with auth0-spa-js, connects an
account at a mock OIDC provider, exchanges the refresh token twice (one
provider refresh), calls the provider's userinfo with the returned token
and disconnects (one revocation), then scans the server log for tokens.
