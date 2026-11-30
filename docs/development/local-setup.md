# Local setup

## Prerequisites

- Node.js 24 or newer
- pnpm 12.16.1
- Git
- Docker Engine and Docker Compose (only for PostgreSQL integration tests)

The repository pins pnpm in `package.json`. If Corepack is available, enable it
with `corepack enable`.

## Install and configure

```sh
pnpm install
cp .env.example .env
```

The API reads `API_HOST` and `API_PORT` from the root `.env` file. Values are
validated at startup; invalid configuration stops startup with a message
naming the variables, not their values. Defaults allow local development
without a populated `.env`. Never commit `.env`.

Authentication is unconfigured by default; `/v1/me` returns service
unavailable rather than allowing anonymous access. For authenticated use,
configure `AUTH_ISSUER`, `AUTH_AUDIENCE`, and `AUTH_JWKS_URL` for an external
OIDC provider that issues `at+jwt` tokens for the AgentTrust API audience, and
provide a restricted `DATABASE_URL`. Remote issuer/JWKS URLs must use HTTPS.
No provider credentials or test bypass are included in this repository.

## Development

```sh
pnpm dev
```

The web application is available at <http://localhost:3000>, and the API at
<http://127.0.0.1:3001/health>.

## Checks and builds

```sh
pnpm format       # Apply formatting
pnpm format:check # Check formatting without modifying files
pnpm lint
pnpm typecheck
pnpm test
pnpm build
```

`pnpm test` builds the shared contracts first, then runs the Vitest unit and
service tests. `pnpm build` builds workspace packages in dependency order.
The PostgreSQL integration suite is skipped by `pnpm test` unless a database
is configured; CI runs it as a separate required-database job.

## PostgreSQL policy and identity integration tests

The local database is disposable. When authentication is configured and
`DATABASE_URL` is present, the API uses it for identity, tenant/membership,
and protected policy-read persistence. Policy reads still fail closed unless
the configured authenticator and database-backed authorization succeed. Set
local-only credentials in your shell; do not commit them:

```sh
export POSTGRES_PASSWORD='choose-a-local-only-password'
export MIGRATION_DATABASE_URL="postgresql://postgres:${POSTGRES_PASSWORD}@127.0.0.1:54329/agenttrust"
export DATABASE_URL='postgresql://agenttrust_app:choose-a-different-local-password@127.0.0.1:54329/agenttrust'
pnpm db:up
pnpm db:test:prepare
pnpm test:integration
pnpm db:down
```

`db:up` waits for PostgreSQL's health check. `db:test:prepare` applies
migrations with the migration URL and creates a
dedicated non-owner test role matching the application URL, with no membership
or role administration endpoint. The test job
requires both URLs and fails if they are missing. To remove the disposable database and its volume, run `pnpm db:test:clean`
while `POSTGRES_PASSWORD` is still exported; this deletes all local test
database contents.

## Browser tests

Playwright configuration and an application-shell smoke test live in
`apps/web/e2e`. On Linux, install the browser and its system dependencies with
`pnpm exec playwright install --with-deps chromium` (this may require
administrator privileges), then run `pnpm test:e2e`. Browser tests are not part
of the initial CI job.
