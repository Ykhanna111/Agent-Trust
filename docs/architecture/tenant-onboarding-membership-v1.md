# Tenant onboarding and membership v1

## Status and boundaries

Phase 1.5 provides explicit, authenticated tenant creation and existing-identity
membership management. It does not provide email invitations, membership
provisioning UI, MFA, ownership transfer, custom roles, or public policy APIs.

Authentication alone does not create tenants or memberships. A verified
internal identity may call `POST /v1/tenants`; that action creates the tenant
and initial owner membership in one PostgreSQL transaction.

## API

- `POST /v1/tenants`
- `GET /v1/tenants/:tenantId`
- `GET /v1/tenants/:tenantId/memberships`
- `POST /v1/tenants/:tenantId/memberships`
- `PATCH /v1/tenants/:tenantId/memberships/:identityId`

All routes use the existing bearer-token authenticator and verified internal
principal. Tenant IDs are server-generated for creation. The API accepts only
display name/description, target existing identity ID/role, or explicit
lifecycle operation/revision. Caller identity, tenant ownership, role claims,
raw JWTs, and permission arrays are rejected.

Tenant and cross-tenant misses return generic non-enumerating responses.

## Role matrix

| Role           | Tenant access                      | Membership administration                      |
| -------------- | ---------------------------------- | ---------------------------------------------- |
| owner          | All tenant operations              | Read/create/update/suspend/revoke              |
| admin          | All tenant operations              | Read and manage non-owner/non-admin operations |
| policy_manager | Tenant read and policy permissions | None                                           |
| developer      | Tenant read and policy permissions | None                                           |
| auditor        | Tenant read                        | Read roster                                    |
| viewer         | Tenant read                        | None                                           |

The owner may assign `admin`. Administrators may assign all roles except
`owner` and `admin`. Self-role changes and self-provisioning are denied.
Owners cannot be suspended, revoked, role-changed, or removed.

## Lifecycle

Membership states are `active`, `suspended`, and `revoked`. A suspended
membership may be reactivated. A revoked membership cannot be reactivated;
re-provisioning requires a later explicit historical-membership policy. Updates
require the current revision and stale revisions are denied.

Successful operations append `TENANT_CREATED`,
`MEMBERSHIP_CREATED`, `MEMBERSHIP_ROLE_CHANGED`,
`MEMBERSHIP_SUSPENDED`, `MEMBERSHIP_REACTIVATED`, or
`MEMBERSHIP_REVOKED` events in the mutation transaction.

## Transaction and isolation

Tenant and membership mutations begin a transaction, set verified issuer,
subject, identity and tenant context, lock actor identity/membership/tenant,
verify the role permission and role-specific rules, and lock the target
membership before revision validation and mutation. The mutation and event
insert commit together.

RLS is defense in depth. The application transaction sets the tenant and
membership role only after trusted database authorization. Context values are
transaction-local. The restricted app role has no status/role update privilege
and cannot bypass RLS.

## Abusive onboarding and limitations

Self-service creation has no permanent platform quota. Rate limiting is
deferred as an explicit release-blocking operational control before public
self-service onboarding. Deployment-specific trusted-proxy configuration must
be required before any IP-based limit is considered.

The current provisioner requires an existing internal identity ID. A target
must authenticate successfully at least once. Email invitations are not
implemented. No provider, membership provisioning UI, backup/recovery
workflow, or production tenant administration process is activated.

The Phase 1.6 abuse-control decision and fail-closed acceptance criteria are
tracked in the [Phase 1 execution plan](../roadmap/phase-1-security-core-plan.md).
