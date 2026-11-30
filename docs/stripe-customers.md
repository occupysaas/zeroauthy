# Stripe customers on login

Use the **Stripe customer (post-login)** Action template to give each user a
Stripe customer ID. Existing users receive a customer on their next login.
This template creates customers only; it does not create subscriptions,
charge customers, or grant product access.

## Setup

1. In the tenant console, open **Actions → Library → Create Action**.
2. Under **Start from a template**, select **Stripe customer (post-login)**.
   The trigger is set to `post-login`.
3. Enter `STRIPE_SECRET_KEY` as an Action secret, starting with a Stripe test
   key during setup. The optional `STRIPE_API_BASE` secret defaults to
   `https://api.stripe.com`; leave it unset for Stripe. Only point it at an
   endpoint you control: the Action sends the key there.
4. Create the Action. Replace the `CLAIM` namespace in its draft with a
   namespace owned by your site, save, wait for the build, and deploy.
5. Bind the deployed Action to **post-login** under **Actions → Triggers**.
   No npm dependencies are required.

The key belongs only in the Action secret. Do not put it into the source,
a seed file, user metadata, a token, or a log. For seed files and the Deploy
CLI, use the same code below as the Action source, select `node22` and
`post-login`, provide secrets through your deployment secret mechanism,
deploy, and add the post-login binding. See [Actions](actions.md).

## Claims and stored customer IDs

The Action stores the customer ID as `app_metadata.stripe_customer_id` and
adds it to both the ID token and access token using the `CLAIM` constant
(default `https://example.com/stripe_customer_id`). Your application must
use the same namespace when reading tokens. Only the customer ID is added;
the Stripe key never belongs in tokens.

When metadata already contains the ID, the Action reuses it without calling
Stripe. Otherwise it sends `email`, `name`, and
`metadata[zeroauthy_user_id]` in a form-encoded customer request. Missing
email and name are sent as empty strings. `Idempotency-Key` is
`zeroauthy-customer-<user_id>` so concurrent first logins reuse the same
customer. Stripe idempotency retention is finite: keep the persisted
metadata and reconcile uncertain old requests before a manual retry.

## Failure policy

`FAIL_OPEN = true` lets login continue without the claim when Stripe returns
an error, cannot be reached, times out after three seconds, or returns an
invalid customer response. No customer ID is stored and the next login
retries. Logs contain only `stripe customer: HTTP <status>`; status `0`
means no HTTP response was received. Neither the key nor response body is
logged. Change `FAIL_OPEN` to `false` to deny login on these failures, then
save and redeploy. Applications must handle an absent claim under the
default policy.

## Migrate an existing integration

If your site already creates Stripe customers, populate each matching
user’s `app_metadata.stripe_customer_id` using the Management API
(`PATCH /api/v2/users/{id}` with an `app_metadata` object), or include it in
a user import. Preserve other metadata. Match users to the correct
customer and Stripe account; do not guess from email alone. Pause the old
customer-creation path while you reconcile existing users and enable this
Action, so the two paths cannot create different customers.

A one-off backfill is optional: your site can use the Management API and
Stripe to create or map customers before their next login. Plan for
pagination, rate limits and idempotent retries. This template does not
perform a bulk backfill.

## Remove the template

Remove its post-login binding, then delete the Action and its secrets if
no longer needed. Remove application reliance on the token claim. Existing
Stripe customers and user metadata remain; remove or reconcile them
separately according to your site’s data policy.

## Action source

```javascript
// Replace this claim namespace with your site's namespace.
const CLAIM = 'https://example.com/stripe_customer_id';
const FAIL_OPEN = true;

exports.onExecutePostLogin = async (event, api) => {
  let id = event.user.app_metadata?.stripe_customer_id;
  if (!id) {
    let status = 0;
    try {
      const base = event.secrets.STRIPE_API_BASE || 'https://api.stripe.com';
      const response = await fetch(base + '/v1/customers', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + event.secrets.STRIPE_SECRET_KEY,
          'Content-Type': 'application/x-www-form-urlencoded',
          'Idempotency-Key': 'zeroauthy-customer-' + event.user.user_id,
        },
        body: new URLSearchParams({
          email: event.user.email || '',
          name: event.user.name || '',
          'metadata[zeroauthy_user_id]': event.user.user_id,
        }).toString(),
        signal: AbortSignal.timeout(3000),
      });
      status = response.status;
      if (!response.ok) throw new Error('Stripe request failed');
      const customer = await response.json();
      if (typeof customer.id !== 'string' || !customer.id.startsWith('cus_')) {
        throw new Error('Invalid Stripe customer');
      }
      id = customer.id;
      api.user.setAppMetadata('stripe_customer_id', id);
    } catch {
      console.log('stripe customer: HTTP ' + status);
      if (!FAIL_OPEN) api.access.deny('Stripe customer unavailable');
      return;
    }
  }
  api.idToken.setCustomClaim(CLAIM, id);
  api.accessToken.setCustomClaim(CLAIM, id);
};
```

## Acceptance checks

`make e2e-stripe` uses a loopback fake and a throwaway fixture key; it needs
no Stripe account. It checks form fields, first and repeat login, concurrent
creation, both token claims, metadata, failure and timeout behavior, and
secret-free logs. The fake’s control API is test-only and must never be
exposed as a production service.

The maintainer may opt into a live test-mode check by setting
`E2E_STRIPE_TEST_KEY` and running `make e2e-stripe`. The lane refuses keys
that do not start with `sk_test_`, including live keys. It runs the same
Action against Stripe test mode and deletes the disposable customer in
cleanup. Do not enable that variable in routine CI. No live check was run
as part of implementing the template; the maintainer records its result.
