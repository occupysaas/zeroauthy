.PHONY: e2e-replicas e2e-upgrade e2e-tenants e2e-stripe e2e-acul e2e-a11y e2e-loading e2e-network-acls e2e-token-vault e2e-forms e2e-forms-deploy e2e-social-providers e2e-ciba e2e-dcr e2e-my-org e2e-my-account e2e-ad e2e-saml e2e-wsfed e2e-scim e2e-self-service e2e-logout e2e-refresh-tokens e2e-apple e2e-github e2e-client-auth e2e-passkeys e2e-passwordless e2e-mfa e2e-events e2e-logs e2e-organizations-ii e2e-organizations build test test-group test-groups test-wallclock test-sql lint generate check-sources e2e e2e-actions e2e-actions-ii e2e-rbac e2e-email-accounts e2e-social e2e-deploy e2e-signing e2e-email e2e-branding e2e-domains conformance console

build:
	CGO_ENABLED=0 go build -trimpath -o bin/zeroauthy ./cmd/zeroauthy
	CGO_ENABLED=0 go build -trimpath -o bin/zeroauthy-store-memory ./cmd/zeroauthy-store-memory

test:
	go test ./...

# One area of the Go tests, as CI runs it: make test-group G=protocol
# (G=store-sqlite:2 for one store shard; ARGS="-race -v" for extra flags).
test-group:
	@test -n "$(G)" || { echo "usage: make test-group G=<group> [ARGS=...]; groups: make test-groups" >&2; exit 2; }
	./scripts/test-group.sh $(G) $(ARGS)

test-groups:
	./scripts/test-group.sh --list

# Only the tests with wall-clock checks, enforced: make test-wallclock
test-wallclock:
	./scripts/test-wallclock.sh $(ARGS)

test-sql:
	./scripts/test-sql.sh

lint:
	go vet ./...

generate:
	go generate ./...

check-sources:
	./scripts/check-sources.sh api/authentication.yaml
	./scripts/check-sources.sh api/management.yaml
	./scripts/check-sources.sh api/myaccount.yaml
	./scripts/check-sources.sh api/myorg.yaml

e2e:
	./tests/e2e/run-m3.sh
	./tests/e2e/run-browser.sh

e2e-client-auth:
	./tests/e2e/run-m35-client-auth.sh

e2e-passkeys:
	./tests/e2e/run-m33b-passkeys.sh

e2e-passwordless:
	./tests/e2e/run-m34-passwordless.sh

e2e-mfa:
	./tests/e2e/run-m33-mfa.sh

e2e-events:
	./tests/e2e/run-m32-events.sh

e2e-logs:
	./tests/e2e/run-m31-logs.sh

e2e-actions:
	./tests/e2e/run-m27-actions.sh

e2e-organizations-ii:
	./tests/e2e/run-m30-organizations-ii.sh

e2e-organizations:
	./tests/e2e/run-m29-organizations.sh

e2e-rbac:
	./tests/e2e/run-m26-rbac.sh

e2e-email-accounts:
	./tests/e2e/run-m25-email-accounts.sh

e2e-apple:
	./tests/e2e/run-m39a-apple.sh

e2e-github:
	./tests/e2e/run-m39c-github.sh

e2e-social-providers:
	./tests/e2e/run-m39b-social.sh

e2e-enterprise-oidc:
	./tests/e2e/run-m36-enterprise-oidc.sh

e2e-social:
	./tests/e2e/run-m24-social.sh

e2e-token-vault:
	./tests/e2e/run-m43-token-vault.sh

e2e-deploy:
	./tests/e2e/run-m20-deploy.sh

e2e-forms:
	./tests/e2e/run-m38b-forms.sh

e2e-network-acls:
	./tests/e2e/run-m38c-network-acls.sh

e2e-forms-deploy:
	./tests/e2e/run-m38b-forms-deploy.sh

e2e-signing:
	./tests/e2e/run-m20-signing.sh

e2e-email:
	./tests/e2e/run-m21-email.sh

e2e-tenants:
	./tests/e2e/run-browser.sh m47-tenants.spec.mjs

e2e-branding:
	./tests/e2e/run-m22-branding.sh

e2e-domains:
	./tests/e2e/domains/run-acme.sh http01,tlsalpn,dns01
	./tests/e2e/run-m23-domains.sh

conformance:
	./tests/conformance/run.sh $(PLANS)

# The admin console: install, lint, typecheck, test, regenerate the API
# types and rebuild console/dist (committed, embedded by go:embed).
console:
	cd console && npm ci --no-audit --no-fund
	cd console && npm run gen && npm run lint && npm run typecheck && npm test && npm run build

e2e-actions-ii:
	./tests/e2e/run-m28-actions-ii.sh

e2e-refresh-tokens:
	./tests/e2e/run-m48-refresh-tokens.sh

e2e-logout:
	./tests/e2e/run-m41a-logout.sh

e2e-saml:
	./tests/e2e/run-m37a-saml.sh

e2e-wsfed:
	./tests/e2e/run-m37b-wsfed.sh

e2e-scim:
	./tests/e2e/run-m37c-scim.sh

e2e-self-service:
	./tests/e2e/run-m37c-assistant.sh

e2e-ad:
	./tests/e2e/run-m38a-ad.sh

e2e-my-account:
	./tests/e2e/run-m42a-my-account.sh

e2e-my-org:
	./tests/e2e/run-m42b-my-org.sh

e2e-ciba:
	./tests/e2e/run-m41c-ciba.sh
e2e-dcr:
	./tests/e2e/run-m41b-dcr.sh

e2e-acul:
	./tests/e2e/run-m44-acul.sh

# Read replicas: login on fresh data, during lag, after recovery and with the reader stopped.
e2e-replicas:
	bash tests/e2e/run-replicas.sh

# Rolling upgrades: the previous release on this schema, and the console notice.
e2e-upgrade:
	./tests/e2e/run-upgrade.sh

e2e-a11y:
	./tests/e2e/run-a11y.sh

e2e-loading:
	./tests/e2e/run-loading.sh

e2e-stripe:
	./tests/e2e/run-m38e-stripe.sh
