# First login from an app

This walks through a first login with an Auth0 SDK: a tenant, an application
with a connection enabled, a user, and an
[express-openid-connect](https://github.com/auth0/express-openid-connect) app
that signs that user in. It takes about ten minutes.

Start zeroauthy and create your operator first, with steps 1–4 of the
[set-up in the README](../README.md#set-up). You also need Node.js 20.19 or
later for the sample app.

Want zeroauthy as a throwaway login server for automated tests instead? The
[testing guide](testing.md) starts a seeded tenant with one command.

## 1. Create a tenant

In the console, open the tenant switcher in the header and choose **Create
tenant**:

- **Name:** `acme`
- **Domains:** `localhost:8443`

A tenant is reached by its host. With no `server.base_domain` configured (as
here), you give each tenant its domains yourself, port included. In production
you set `base_domain` and tenant `acme` is served at `acme.<base_domain>`
([deployment](deployment.md#dns-and-hosts)).

The new tenant already has a database connection named
`Username-Password-Authentication`.

## 2. Create an application

Switch to the `acme` tenant, open **Applications → Create application**, name it
`My Web App` and choose **Regular web app**. On its **Settings** tab:

- **Allowed callback URLs:** `http://localhost:3000/callback`
- **Allowed logout URLs:** `http://localhost:3000`

Save. The application's **Connections** tab should show
`Username-Password-Authentication` already on: a new application starts with
every connection of the tenant enabled, unless the tenant flag
`enable_client_connections` is off. Without a connection, nobody can sign in to
the application.

Note the **Domain** (`localhost:8443`), **Client ID** and **Client secret**
from the Settings tab.

## 3. Create a user

Open **Users → Create user**, pick `Username-Password-Authentication`, and
enter an email and a password that meets the connection's policy. (Or leave
users to sign up from the login page.)

## 4. Log in from an app

```bash
mkdir my-app && cd my-app
npm init -y >/dev/null
npm install express express-openid-connect
```

Save this as `server.js`:

```js
const express = require('express');
const { auth, requiresAuth } = require('express-openid-connect');

const app = express();
app.use(auth({
  issuerBaseURL: process.env.ISSUER_BASE_URL, // https://localhost:8443
  baseURL: 'http://localhost:3000',
  clientID: process.env.CLIENT_ID,
  clientSecret: process.env.CLIENT_SECRET,
  clientAuthMethod: 'client_secret_post',    // the application's default token endpoint method
  secret: process.env.SESSION_SECRET,         // any long random string
  authRequired: false,
  authorizationParams: { response_type: 'code', scope: 'openid profile email' },
}));

app.get('/', (req, res) => res.send(req.oidc.isAuthenticated()
  ? `Hello ${req.oidc.user.email} <a href="/logout">Log out</a>`
  : '<a href="/login">Log in</a>'));
app.get('/profile', requiresAuth(), (req, res) => res.json(req.oidc.user));

app.listen(3000, () => console.log('http://localhost:3000'));
```

Run it, trusting zeroauthy's local CA (`zeroauthy-ca.pem` from the README's
step 2; copy it again if zeroauthy restarted since):

```bash
NODE_EXTRA_CA_CERTS=../zeroauthy-ca.pem \
ISSUER_BASE_URL=https://localhost:8443 \
CLIENT_ID=<client id> CLIENT_SECRET=<client secret> \
SESSION_SECRET="$(openssl rand -hex 32)" \
node server.js
```

Open <http://localhost:3000>, click **Log in**, and sign in on zeroauthy's
login page with the user from step 3. You land back on the app with
"Hello you@…", and <http://localhost:3000/profile> shows the ID token claims.

The app itself can stay on `http://localhost`; only zeroauthy needs HTTPS.
Other SDKs (auth0-spa-js, auth0-react, nextjs-auth0) take the same domain
(`localhost:8443`) and client ID; each application's **Quick start** tab in
the console has snippets.

## Do the same with the API

Steps 1–3 call the same APIs that scripts can use. To automate them, get a
Management API token for the tenant: create a **Machine to machine**
application and, on its **APIs** tab, authorize it for the tenant's
Management API (`https://localhost:8443/api/v2/`) with the permissions it
needs (for example `read:users`). Then:

```bash
TOKEN=$(curl -s --cacert zeroauthy-ca.pem https://localhost:8443/oauth/token \
  -d grant_type=client_credentials -d client_id=<m2m client id> \
  -d client_secret=<m2m client secret> -d audience=https://localhost:8443/api/v2/ \
  | jq -r .access_token)

curl -s --cacert zeroauthy-ca.pem https://localhost:8443/api/v2/users \
  -H "Authorization: Bearer $TOKEN"
```

node-auth0, the Auth0 CLI and the Deploy CLI work against that domain too
([Management API](management-api.md)). To create tenants from a script or
keep them in version control, use a
[seed file](deployment.md#seed-files).
