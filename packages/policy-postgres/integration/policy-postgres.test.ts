import { createHash, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  PolicyAuthorizationDenied,
  PolicyRepositoryConflict,
  PolicyManagementService,
  type PolicyActorContext,
  type PolicyAuthorizationPort,
  type PolicyPermission,
} from "@agenttrust/policy-management";
import { TestPolicyAuthorization } from "@agenttrust/policy-management/testing";
import {
  AuthenticationRejected,
  createPolicyActorContext,
  MembershipPolicyAuthorization,
  type ExternalIdentity,
  type VerifiedPrincipal,
} from "@agenttrust/identity";
import {
  createIdentityAuthenticator,
  createJwtAccessTokenVerifier,
} from "@agenttrust/identity";
import { buildApp } from "../../../apps/api/src/app.js";
import { createHmacKeyRing } from "../../../apps/api/src/hmac-key-ring.js";
import { fingerprintIdempotencyKey } from "../../../apps/api/src/idempotency.js";
import { Client, Pool } from "pg";
import {
  createPolicyPostgresRepository,
  createPolicyPostgresIdentityRepository,
  migratePolicyDatabase,
  PolicyPostgresUnavailable,
  createTenantPostgresRepository,
} from "../src/index.js";

const databaseUrl = process.env.DATABASE_URL;
const migrationUrl = process.env.MIGRATION_DATABASE_URL;
const databaseConfigured = Boolean(databaseUrl && migrationUrl);

if (process.env.POLICY_POSTGRES_REQUIRED === "1" && !databaseConfigured) {
  throw new Error(
    "DATABASE_URL and MIGRATION_DATABASE_URL are required for PostgreSQL integration tests.",
  );
}

const allPermissions: PolicyPermission[] = [
  "policy:create",
  "policy:read",
  "policy:edit",
  "policy:publish",
  "policy:disable",
  "policy:rollback",
];

const appPool = databaseConfigured
  ? new Pool({
      connectionString: databaseUrl,
      max: 8,
      connectionTimeoutMillis: 5_000,
      application_name: "agenttrust-policy-integration-tests",
    })
  : undefined;
const migrationPool = databaseConfigured
  ? new Pool({
      connectionString: migrationUrl,
      max: 1,
      connectionTimeoutMillis: 5_000,
      application_name: "agenttrust-policy-integration-migrations",
    })
  : undefined;
const repository = databaseConfigured
  ? createPolicyPostgresRepository({
      connectionString: databaseUrl!,
      maxConnections: 8,
    })
  : undefined;
const identityRepository = databaseConfigured
  ? createPolicyPostgresIdentityRepository({
      connectionString: databaseUrl!,
      maxConnections: 4,
    })
  : undefined;
const tenantRepository = databaseConfigured
  ? createTenantPostgresRepository({
      connectionString: databaseUrl!,
      maxConnections: 8,
    })
  : undefined;
const openApiApps: ReturnType<typeof buildApp>[] = [];

function actor(tenantId = `tenant-${randomUUID()}`): PolicyActorContext {
  return { actorId: `operator-${randomUUID()}`, tenantId };
}

function newService(
  repo = repository!,
  policyId = `policy-${randomUUID()}`,
  eventId: () => string = () => `event-${randomUUID()}`,
  authorization: PolicyAuthorizationPort = new TestPolicyAuthorization(
    allPermissions,
  ),
  now: () => Date = () => new Date(),
): PolicyManagementService {
  return new PolicyManagementService({
    repository: repo,
    authorization,
    policyIds: { nextPolicyId: () => policyId },
    eventIds: { nextEventId: eventId },
    clock: { now },
  });
}

function newMembershipService(repo = repository!): PolicyManagementService {
  return new PolicyManagementService({
    repository: repo,
    authorization: new MembershipPolicyAuthorization(),
    policyIds: { nextPolicyId: () => `policy-${randomUUID()}` },
    eventIds: { nextEventId: () => `event-${randomUUID()}` },
    clock: { now: () => new Date() },
  });
}

function policyCreateApiApp(
  principal: VerifiedPrincipal,
  service: PolicyManagementService,
  keyRing: ReturnType<typeof createHmacKeyRing>,
  reservationWaitMilliseconds = 1_000,
) {
  return buildApp(
    { logger: false },
    {
      identityAuthenticator: {
        async authenticateAuthorizationHeader(value) {
          if (value !== "Bearer integration-token") {
            throw new AuthenticationRejected();
          }
          return principal;
        },
      },
      hmacKeyRing: keyRing,
      idempotencyReservationWaitMilliseconds: reservationWaitMilliseconds,
      policyManagementService: service,
    },
  );
}

function externalIdentity(
  subject = `subject-${randomUUID()}`,
): ExternalIdentity {
  const issuedAt = Math.floor(Date.now() / 1000);
  return {
    issuer: "https://issuer.example.test/",
    subject,
    issuedAt,
    expiresAt: issuedAt + 600,
  };
}

function policyInput(name = "Integration policy") {
  return {
    name,
    rules: [
      {
        ruleId: "allow-read",
        effect: "ALLOW" as const,
        priority: 10,
        match: {
          agentIds: ["agent-1"],
          toolNames: ["catalog"],
          operations: ["read"],
        },
      },
    ],
  };
}

async function createDraft(
  service: PolicyManagementService,
  owner: PolicyActorContext,
) {
  await migrationPool!.query(
    "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active') ON CONFLICT DO NOTHING",
    [owner.tenantId],
  );
  return service.createPolicy(owner, policyInput());
}

const integrationSuite = databaseConfigured ? describe : describe.skip;

const migrationNames = [
  "0001_policy_store.sql",
  "0002_identity_tenant_membership.sql",
  "0003_membership_lock_capabilities.sql",
  "0004_tenant_membership_onboarding.sql",
  "0005_tenant_insert_compatibility.sql",
  "0006_tenant_membership_rls_context.sql",
  "0007_tenant_membership_roster_rls.sql",
];

function migrationChecksum(sql: string): string {
  return createHash("sha256").update(sql).digest("hex");
}

integrationSuite("PostgreSQL policy repository", () => {
  beforeAll(async () => {
    await migratePolicyDatabase(migrationPool!);
  });

  afterAll(async () => {
    await Promise.all(openApiApps.splice(0).map((app) => app.close()));
    await identityRepository?.close();
    await tenantRepository?.close();
    await repository?.close();
    await appPool?.end();
    await migrationPool?.end();
  });

  it("lists authorized tenant-scoped summaries with bounded keyset pages", async () => {
    const tenantA = `tenant-${randomUUID()}`;
    const tenantB = `tenant-${randomUUID()}`;
    const principals = await Promise.all(
      Array.from({ length: 6 }, () =>
        identityRepository!.resolveVerifiedExternalIdentity(externalIdentity()),
      ),
    );
    const otherTenantOwner =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      `INSERT INTO tenants (tenant_id, status)
       VALUES ($1, 'active'), ($2, 'active')`,
      [tenantA, tenantB],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ${principals
         .map(
           (_, index) =>
             `($1, $${index + 2}, '${
               [
                 "owner",
                 "admin",
                 "policy_manager",
                 "developer",
                 "auditor",
                 "viewer",
               ][index]
             }', 'active', 1, now(), now())`,
         )
         .join(", ")},
              ($${principals.length + 2}, $${principals.length + 3},
               'owner', 'active', 1, now(), now())`,
      [
        tenantA,
        ...principals.map((principal) => principal.identityId),
        tenantB,
        otherTenantOwner.identityId,
      ],
    );

    const ownerActor = createPolicyActorContext(principals[0]!, tenantA);
    const draftService = newService(
      repository!,
      "policy-aaa-summary-fixture",
      () => `event-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
    );
    const draftOnly = await draftService.createPolicy(
      ownerActor,
      policyInput("Draft only"),
    );

    const versionedService = newService(
      repository!,
      "policy-bbb-summary-fixture",
      () => `event-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
    );
    const versioned = await versionedService.createPolicy(
      ownerActor,
      policyInput("Superseded version"),
    );
    await versionedService.publish(
      ownerActor,
      versioned.definition.policyId,
      1,
      1,
      1,
    );
    await versionedService.createVersion(
      ownerActor,
      versioned.definition.policyId,
      1,
      2,
    );
    await versionedService.publish(
      ownerActor,
      versioned.definition.policyId,
      2,
      1,
      3,
    );

    const disabledService = newService(
      repository!,
      "policy-ccc-summary-fixture",
      () => `event-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
    );
    const disabled = await disabledService.createPolicy(
      ownerActor,
      policyInput("Disabled"),
    );
    const activeDisabled = await disabledService.publish(
      ownerActor,
      disabled.definition.policyId,
      1,
      1,
      1,
    );
    await disabledService.disable(
      ownerActor,
      disabled.definition.policyId,
      1,
      activeDisabled.lifecycle.revision,
      2,
      "SECURITY_CONCERN",
    );

    const otherTenantService = newService(
      repository!,
      "policy-zzz-other-tenant",
      () => `event-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
    );
    await otherTenantService.createPolicy(
      createPolicyActorContext(otherTenantOwner, tenantB),
      policyInput("Other tenant"),
    );

    const expectedIds = [
      draftOnly.definition.policyId,
      versioned.definition.policyId,
      disabled.definition.policyId,
    ].sort();
    const allRolePages: string[][] = [];
    for (const principal of principals) {
      const service = newService(
        repository!,
        `unused-${randomUUID()}`,
        () => `event-${randomUUID()}`,
        new MembershipPolicyAuthorization(),
      );
      const listActor = createPolicyActorContext(principal, tenantA);
      const firstPage = await service.listPolicySummaries(
        listActor,
        undefined,
        2,
      );
      const secondPage = await service.listPolicySummaries(
        listActor,
        firstPage.nextAfterPolicyId,
        2,
      );
      const ids = [
        ...firstPage.items.map((item) => item.policyId),
        ...secondPage.items.map((item) => item.policyId),
      ];
      expect(ids).toEqual(expectedIds);
      expect(new Set(ids).size).toBe(ids.length);
      expect(
        [...firstPage.items, ...secondPage.items].every(
          (summary) => summary.tenantId === tenantA,
        ),
      ).toBe(true);
      allRolePages.push(ids);
    }
    expect(
      allRolePages.every((ids) => ids.join(",") === expectedIds.join(",")),
    ).toBe(true);

    const readerService = newService(
      repository!,
      `unused-${randomUUID()}`,
      () => `event-${randomUUID()}`,
      new MembershipPolicyAuthorization(),
    );
    const draftSummary = await readerService.listPolicySummaries(
      ownerActor,
      undefined,
      1,
    );
    expect(draftSummary.items[0]).toMatchObject({
      tenantId: tenantA,
      policyId: expectedIds[0],
      aggregateRevision: 1,
      latestVersionNumber: 1,
      activeVersionNumber: null,
    });

    const versionedSummary = (
      await readerService.listPolicySummaries(ownerActor, expectedIds[0], 2)
    ).items.find(
      (summary) => summary.policyId === versioned.definition.policyId,
    );
    expect(versionedSummary).toMatchObject({
      policyId: versioned.definition.policyId,
      aggregateRevision: 4,
      latestVersionNumber: 2,
      activeVersionNumber: 2,
    });
    expect(
      (
        await versionedService.listVersions(
          ownerActor,
          versioned.definition.policyId,
        )
      )[0]?.lifecycle.state,
    ).toBe("superseded");
    const disabledVersions = await disabledService.listVersions(
      ownerActor,
      disabled.definition.policyId,
    );
    expect(disabledVersions[0]?.lifecycle.state).toBe("disabled");

    const pageBeforeConcurrentCreate = await readerService.listPolicySummaries(
      ownerActor,
      undefined,
      2,
    );
    const concurrentId = "policy-mmm-created-between-pages";
    await newService(
      repository!,
      concurrentId,
      () => `event-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
    ).createPolicy(ownerActor, policyInput("Created between pages"));
    const pageAfterConcurrentCreate = await readerService.listPolicySummaries(
      ownerActor,
      pageBeforeConcurrentCreate.nextAfterPolicyId,
      100,
    );
    expect(
      pageAfterConcurrentCreate.items.some(
        (summary) => summary.policyId === concurrentId,
      ),
    ).toBe(true);

    const noMembership =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await expect(
      readerService.listPolicySummaries(
        createPolicyActorContext(noMembership, tenantA),
      ),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });
    await expect(
      readerService.listPolicySummaries(
        createPolicyActorContext(principals[0]!, tenantB),
      ),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });

    for (const status of ["suspended", "revoked"] as const) {
      const principal =
        await identityRepository!.resolveVerifiedExternalIdentity(
          externalIdentity(),
        );
      await migrationPool!.query(
        `INSERT INTO tenant_memberships
          (tenant_id, identity_id, role, status, revision, created_at, updated_at)
         VALUES ($1, $2, 'viewer', $3, 1, now(), now())`,
        [tenantA, principal.identityId, status],
      );
      await expect(
        readerService.listPolicySummaries(
          createPolicyActorContext(principal, tenantA),
        ),
      ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });
    }

    const inactiveIdentity =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'viewer', 'active', 1, now(), now())`,
      [tenantA, inactiveIdentity.identityId],
    );
    await migrationPool!.query(
      "UPDATE external_identities SET status = 'suspended' WHERE identity_id = $1",
      [inactiveIdentity.identityId],
    );
    await expect(
      readerService.listPolicySummaries(
        createPolicyActorContext(inactiveIdentity, tenantA),
      ),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });

    const revokedIdentity =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'viewer', 'active', 1, now(), now())`,
      [tenantA, revokedIdentity.identityId],
    );
    await migrationPool!.query(
      "UPDATE external_identities SET status = 'revoked' WHERE identity_id = $1",
      [revokedIdentity.identityId],
    );
    await expect(
      readerService.listPolicySummaries(
        createPolicyActorContext(revokedIdentity, tenantA),
      ),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });

    const inactiveTenant =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    const inactiveTenantId = `tenant-${randomUUID()}`;
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [inactiveTenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [inactiveTenantId, inactiveTenant.identityId],
    );
    await migrationPool!.query(
      "UPDATE tenants SET status = 'inactive' WHERE tenant_id = $1",
      [inactiveTenantId],
    );
    await expect(
      readerService.listPolicySummaries(
        createPolicyActorContext(inactiveTenant, inactiveTenantId),
      ),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });
  });

  it("serves protected policy read APIs through Fastify with PostgreSQL authorization", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const roles = [
      "owner",
      "admin",
      "policy_manager",
      "developer",
      "auditor",
      "viewer",
    ] as const;
    const principals = await Promise.all(
      roles.map(() =>
        identityRepository!.resolveVerifiedExternalIdentity(externalIdentity()),
      ),
    );
    const suspendedPrincipal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    const revokedPrincipal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    const noMembershipPrincipal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ${roles
         .map(
           (_, index) =>
             `($1, $${index + 2}, '${roles[index]}', 'active', 1, now(), now())`,
         )
         .join(", ")}`,
      [tenantId, ...principals.map((principal) => principal.identityId)],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'viewer', 'suspended', 1, now(), now()),
              ($1, $3, 'viewer', 'revoked', 1, now(), now())`,
      [tenantId, suspendedPrincipal.identityId, revokedPrincipal.identityId],
    );
    let fixtureEventSequence = 0;
    const fixtureEventPrefix = `event-${randomUUID()}`;
    const fixedEventTimestamp = new Date("2026-01-01T00:00:00.000Z");
    const fixtureService = newService(
      repository!,
      `policy-${randomUUID()}`,
      () =>
        `${fixtureEventPrefix}-${String(++fixtureEventSequence).padStart(6, "0")}`,
      new TestPolicyAuthorization(allPermissions),
      () => new Date(fixedEventTimestamp),
    );
    const draft = await fixtureService.createPolicy(
      createPolicyActorContext(principals[0]!, tenantId),
      policyInput(),
    );
    await fixtureService.createVersion(
      createPolicyActorContext(principals[0]!, tenantId),
      draft.definition.policyId,
      1,
      1,
    );
    const firstVersion = await fixtureService.getVersion(
      createPolicyActorContext(principals[0]!, tenantId),
      draft.definition.policyId,
      1,
    );
    const secondVersion = await fixtureService.getVersion(
      createPolicyActorContext(principals[0]!, tenantId),
      draft.definition.policyId,
      2,
    );
    const fixtureEvents = await fixtureService.listEvents(
      createPolicyActorContext(principals[0]!, tenantId),
      draft.definition.policyId,
    );
    expect(fixtureEvents).toHaveLength(2);
    expect(fixtureEvents.map((event) => event.eventId)).toEqual(
      [...fixtureEvents.map((event) => event.eventId)].sort(),
    );
    const otherTenantId = `tenant-${randomUUID()}`;
    const otherTenantOwner =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [otherTenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [otherTenantId, otherTenantOwner.identityId],
    );
    const foreignService = newService(
      repository!,
      `policy-${randomUUID()}`,
      () => `event-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
    );
    const foreignPolicy = await foreignService.createPolicy(
      createPolicyActorContext(otherTenantOwner, otherTenantId),
      policyInput("Foreign tenant policy"),
    );
    const foreignEvent = (
      await foreignService.listEvents(
        createPolicyActorContext(otherTenantOwner, otherTenantId),
        foreignPolicy.definition.policyId,
      )
    )[0]!;
    const sharedPolicyId = `policy-shared-${randomUUID()}`;
    const sharedEventTimestamp = new Date("2026-02-01T00:00:00.000Z");
    const foreignSharedPolicy = await newService(
      repository!,
      sharedPolicyId,
      () => `event-z-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
      () => new Date(sharedEventTimestamp),
    ).createPolicy(
      createPolicyActorContext(otherTenantOwner, otherTenantId),
      policyInput("Foreign shared-id policy"),
    );
    const foreignSharedEvent = (
      await newService(
        repository!,
        sharedPolicyId,
        () => "unused-event",
        new TestPolicyAuthorization(allPermissions),
        () => new Date(sharedEventTimestamp),
      ).listEvents(
        createPolicyActorContext(otherTenantOwner, otherTenantId),
        foreignSharedPolicy.definition.policyId,
      )
    )[0]!;
    const tenantSharedPolicy = await newService(
      repository!,
      sharedPolicyId,
      () => `event-a-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
      () => new Date(sharedEventTimestamp),
    ).createPolicy(
      createPolicyActorContext(principals[0]!, tenantId),
      policyInput("Tenant-local shared-id policy"),
    );
    const tenantSharedEvent = (
      await newService(
        repository!,
        sharedPolicyId,
        () => "unused-event",
        new TestPolicyAuthorization(allPermissions),
        () => new Date(sharedEventTimestamp),
      ).listEvents(
        createPolicyActorContext(principals[0]!, tenantId),
        tenantSharedPolicy.definition.policyId,
      )
    )[0]!;
    const precisionPolicy = await newService(
      repository!,
      `policy-precision-${randomUUID()}`,
      () => `event-precision-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
      () => new Date("2026-03-01T00:00:00.000Z"),
    ).createPolicy(
      createPolicyActorContext(principals[0]!, tenantId),
      policyInput("Microsecond cursor policy"),
    );
    const microsecondEvents = [
      {
        eventId: `event-precision-${randomUUID()}`,
        tenantId,
        policyId: precisionPolicy.definition.policyId,
        versionNumber: 1,
        actorId: principals[0]!.identityId,
        action: "AUTHORIZATION_FAILED" as const,
        timestamp: "2026-03-01T00:00:00.000001Z",
        outcome: "DENIED" as const,
        reasonCode: "AUTHORIZATION_DENIED" as const,
      },
      {
        eventId: `event-precision-${randomUUID()}`,
        tenantId,
        policyId: precisionPolicy.definition.policyId,
        versionNumber: 1,
        actorId: principals[0]!.identityId,
        action: "AUTHORIZATION_FAILED" as const,
        timestamp: "2026-03-01T00:00:00.000002Z",
        outcome: "DENIED" as const,
        reasonCode: "AUTHORIZATION_DENIED" as const,
      },
    ];
    await repository!.transact(async (transaction) => {
      await transaction.appendEvents(microsecondEvents);
    });
    const service = newService(
      repository!,
      `unused-${randomUUID()}`,
      () => `event-${randomUUID()}`,
      new MembershipPolicyAuthorization(),
    );
    const allPrincipals = [
      ...principals,
      suspendedPrincipal,
      revokedPrincipal,
      noMembershipPrincipal,
    ];
    const principalByToken = new Map(
      allPrincipals.map((principal) => [
        `Bearer ${principal.identityId}`,
        principal,
      ]),
    );
    const app = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader(value) {
            const verifiedPrincipal = principalByToken.get(value ?? "");
            if (verifiedPrincipal === undefined) {
              throw new AuthenticationRejected();
            }
            return verifiedPrincipal;
          },
        },
        policyManagementService: service,
      },
    );
    openApiApps.push(app);

    const expectedPolicySummaries = [
      {
        tenantId,
        policyId: draft.definition.policyId,
        aggregateRevision: 2,
        latestVersionNumber: 2,
        activeVersionNumber: null,
      },
      {
        tenantId,
        policyId: tenantSharedPolicy.definition.policyId,
        aggregateRevision: 1,
        latestVersionNumber: 1,
        activeVersionNumber: null,
      },
      {
        tenantId,
        policyId: precisionPolicy.definition.policyId,
        aggregateRevision: 1,
        latestVersionNumber: 1,
        activeVersionNumber: null,
      },
    ].sort((left, right) => left.policyId.localeCompare(right.policyId));

    for (const principal of principals) {
      const response = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({
        tenantId,
        items: expectedPolicySummaries,
        nextAfterPolicyId: null,
      });
      expect(response.body).not.toContain("definition");

      const detail = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(detail.statusCode).toBe(200);
      expect(detail.json()).toEqual({
        tenantId,
        policyId: draft.definition.policyId,
        aggregateRevision: 2,
        latestVersionNumber: 2,
        activeVersionNumber: null,
      });
      expect(detail.body).not.toContain("definition");

      const history = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/versions?limit=1`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(history.statusCode).toBe(200);
      expect(history.json()).toEqual({
        tenantId,
        policyId: draft.definition.policyId,
        items: [firstVersion],
        nextAfterVersionNumber: 1,
      });

      const versionDetail = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/versions/1`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(versionDetail.statusCode).toBe(200);
      expect(versionDetail.json()).toEqual(firstVersion);

      const eventHistory = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/events`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(eventHistory.statusCode).toBe(200);
      expect(eventHistory.json()).toEqual({
        tenantId,
        policyId: draft.definition.policyId,
        items: fixtureEvents,
        nextCursor: null,
      });
    }

    const firstEventPage = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/events?limit=1`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(firstEventPage.statusCode).toBe(200);
    expect(firstEventPage.json()).toEqual({
      tenantId,
      policyId: draft.definition.policyId,
      items: [fixtureEvents[0]],
      nextCursor: {
        timestamp: fixtureEvents[0]!.timestamp,
        eventId: fixtureEvents[0]!.eventId,
      },
    });
    const firstCursor = firstEventPage.json().nextCursor as {
      timestamp: string;
      eventId: string;
    };
    const secondEventPage = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/events?limit=1&afterTimestamp=${encodeURIComponent(firstCursor.timestamp)}&afterEventId=${encodeURIComponent(firstCursor.eventId)}`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(secondEventPage.statusCode).toBe(200);
    expect(secondEventPage.json()).toEqual({
      tenantId,
      policyId: draft.definition.policyId,
      items: [fixtureEvents[1]],
      nextCursor: null,
    });
    expect([
      ...firstEventPage.json().items,
      ...secondEventPage.json().items,
    ]).toEqual(fixtureEvents);

    const nonexistentCursor = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/events?afterTimestamp=2099-01-01T00%3A00%3A00.000000Z&afterEventId=event-nonexistent`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(nonexistentCursor.statusCode).toBe(200);
    expect(nonexistentCursor.json()).toEqual({
      tenantId,
      policyId: draft.definition.policyId,
      items: [],
      nextCursor: null,
    });

    const secondPage = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/versions?limit=1&afterVersionNumber=1`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(secondPage.statusCode).toBe(200);
    expect(secondPage.json()).toEqual({
      tenantId,
      policyId: draft.definition.policyId,
      items: [secondVersion],
      nextAfterVersionNumber: null,
    });
    const secondVersionDetail = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/versions/2`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(secondVersionDetail.statusCode).toBe(200);
    expect(secondVersionDetail.json()).toEqual(secondVersion);

    const activeService = newService(
      repository!,
      `policy-${randomUUID()}`,
      () => `event-${randomUUID()}`,
      new TestPolicyAuthorization(allPermissions),
    );
    const activeDraft = await activeService.createPolicy(
      createPolicyActorContext(principals[0]!, tenantId),
      policyInput("Published detail policy"),
    );
    await activeService.publish(
      createPolicyActorContext(principals[0]!, tenantId),
      activeDraft.definition.policyId,
      1,
      1,
      1,
    );
    const activeDetail = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${activeDraft.definition.policyId}`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(activeDetail.statusCode).toBe(200);
    expect(activeDetail.json()).toEqual({
      tenantId,
      policyId: activeDraft.definition.policyId,
      aggregateRevision: 2,
      latestVersionNumber: 1,
      activeVersionNumber: 1,
    });

    for (const principal of [
      suspendedPrincipal,
      revokedPrincipal,
      noMembershipPrincipal,
    ]) {
      const response = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(response.statusCode).toBe(404);
      expect(response.body).not.toContain(draft.definition.policyId);

      const detail = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(detail.statusCode).toBe(404);
      expect(detail.body).not.toContain(draft.definition.policyId);

      const history = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/versions`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(history.statusCode).toBe(404);
      expect(history.body).not.toContain(draft.definition.policyId);

      const versionDetail = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/versions/1`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(versionDetail.statusCode).toBe(404);
      expect(versionDetail.body).not.toContain(draft.definition.policyId);

      const eventHistory = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/events`,
        headers: { authorization: `Bearer ${principal.identityId}` },
      });
      expect(eventHistory.statusCode).toBe(404);
      expect(eventHistory.body).not.toContain(fixtureEvents[0]!.eventId);
    }

    const inaccessible = await app.inject({
      method: "GET",
      url: `/v1/tenants/${otherTenantId}/policies`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(inaccessible.statusCode).toBe(404);
    expect(inaccessible.body).not.toContain(draft.definition.policyId);
    expect(inaccessible.body).not.toContain(foreignPolicy.definition.policyId);

    const foreignPolicyById = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${foreignPolicy.definition.policyId}`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(foreignPolicyById.statusCode).toBe(404);
    expect(foreignPolicyById.body).not.toContain(
      foreignPolicy.definition.policyId,
    );
    expect(foreignPolicyById.body).not.toContain("Foreign tenant policy");

    const foreignVersionById = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${foreignPolicy.definition.policyId}/versions/1`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(foreignVersionById.statusCode).toBe(404);
    expect(foreignVersionById.body).not.toContain(
      foreignPolicy.definition.policyId,
    );
    expect(foreignVersionById.body).not.toContain("Foreign tenant policy");
    expect(foreignVersionById.body).not.toContain("definition");

    const foreignVersionHistory = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${foreignPolicy.definition.policyId}/versions`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(foreignVersionHistory.statusCode).toBe(404);
    expect(foreignVersionHistory.body).not.toContain(
      foreignPolicy.definition.policyId,
    );
    const foreignEventRequest = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${foreignPolicy.definition.policyId}/events?afterTimestamp=${encodeURIComponent(foreignEvent.timestamp)}&afterEventId=${encodeURIComponent(foreignEvent.eventId)}`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(foreignEventRequest.statusCode).toBe(404);
    expect(foreignEventRequest.body).not.toContain(foreignEvent.eventId);
    expect(foreignEventRequest.body).not.toContain(foreignEvent.action);
    expect(foreignEventRequest.body).not.toContain("Foreign tenant policy");

    expect(foreignSharedEvent.eventId).toMatch(/^event-z-/);
    expect(tenantSharedEvent.eventId).toMatch(/^event-a-/);
    const tenantScopedEvents = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${sharedPolicyId}/events`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(tenantScopedEvents.statusCode).toBe(200);
    expect(tenantScopedEvents.json().items).toEqual([tenantSharedEvent]);
    expect(tenantScopedEvents.body).not.toContain(foreignSharedEvent.eventId);
    const cursorBeforeForeignEvent = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${sharedPolicyId}/events?afterTimestamp=${encodeURIComponent(foreignSharedEvent.timestamp)}&afterEventId=event-y`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(cursorBeforeForeignEvent.statusCode).toBe(200);
    expect(cursorBeforeForeignEvent.json()).toEqual({
      tenantId,
      policyId: sharedPolicyId,
      items: [],
      nextCursor: null,
    });
    expect(cursorBeforeForeignEvent.body).not.toContain(
      foreignSharedEvent.eventId,
    );
    const precisionFirstPage = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${precisionPolicy.definition.policyId}/events?limit=2`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(precisionFirstPage.statusCode).toBe(200);
    expect(precisionFirstPage.json().items).toHaveLength(2);
    expect(precisionFirstPage.json().nextCursor).toEqual({
      timestamp: "2026-03-01T00:00:00.000001Z",
      eventId: microsecondEvents[0]!.eventId,
    });
    const precisionCursor = precisionFirstPage.json().nextCursor as {
      timestamp: string;
      eventId: string;
    };
    const precisionSecondPage = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${precisionPolicy.definition.policyId}/events?limit=2&afterTimestamp=${encodeURIComponent(precisionCursor.timestamp)}&afterEventId=${encodeURIComponent(precisionCursor.eventId)}`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(precisionSecondPage.statusCode).toBe(200);
    expect(precisionSecondPage.json().items).toEqual([microsecondEvents[1]]);
    expect(precisionSecondPage.body).not.toContain(
      microsecondEvents[0]!.eventId,
    );

    const nonexistentPolicy = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/policy-does-not-exist`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(nonexistentPolicy.statusCode).toBe(404);
    expect(nonexistentPolicy.body).not.toContain("policy-does-not-exist");

    const nonexistentHistory = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/policy-does-not-exist/events`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(nonexistentHistory.statusCode).toBe(404);
    expect(nonexistentHistory.body).not.toContain("policy-does-not-exist");

    const nonexistentVersion = await app.inject({
      method: "GET",
      url: `/v1/tenants/${tenantId}/policies/${draft.definition.policyId}/versions/99`,
      headers: { authorization: `Bearer ${principals[0]!.identityId}` },
    });
    expect(nonexistentVersion.statusCode).toBe(404);
    expect(nonexistentVersion.body).not.toContain("versionNumber");
  });

  it("does not preserve transaction-local tenant RLS context after completion", async () => {
    const appRole = await appPool!.query<{
      is_superuser: boolean;
      bypasses_rls: boolean;
      table_name: string;
      owns_table: boolean;
      row_security_enabled: boolean;
      row_security_forced: boolean;
    }>(`
      SELECT r.rolsuper AS is_superuser, r.rolbypassrls AS bypasses_rls,
             c.relname AS table_name, c.relowner = r.oid AS owns_table,
             c.relrowsecurity AS row_security_enabled,
             c.relforcerowsecurity AS row_security_forced
      FROM pg_roles r
      CROSS JOIN pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE r.rolname = current_user AND n.nspname = current_schema()
        AND c.relname IN ('policies', 'policy_create_idempotency')
      ORDER BY c.relname
    `);
    expect(appRole.rows).toEqual([
      {
        is_superuser: false,
        bypasses_rls: false,
        table_name: "policies",
        owns_table: false,
        row_security_enabled: true,
        row_security_forced: true,
      },
      {
        is_superuser: false,
        bypasses_rls: false,
        table_name: "policy_create_idempotency",
        owns_table: false,
        row_security_enabled: true,
        row_security_forced: true,
      },
    ]);

    const appGrants = await appPool!.query<{
      can_select: boolean;
      can_insert_scope: boolean;
      can_insert_state: boolean;
      can_update_state: boolean;
      can_update_fingerprint: boolean;
      can_delete: boolean;
      can_truncate: boolean;
    }>(`
      SELECT
        has_table_privilege(current_user, 'policy_create_idempotency', 'SELECT') AS can_select,
        has_column_privilege(current_user, 'policy_create_idempotency', 'key_fingerprint', 'INSERT') AS can_insert_scope,
        has_column_privilege(current_user, 'policy_create_idempotency', 'state', 'INSERT') AS can_insert_state,
        has_column_privilege(current_user, 'policy_create_idempotency', 'state', 'UPDATE') AS can_update_state,
        has_column_privilege(current_user, 'policy_create_idempotency', 'key_fingerprint', 'UPDATE') AS can_update_fingerprint,
        has_table_privilege(current_user, 'policy_create_idempotency', 'DELETE') AS can_delete,
        has_table_privilege(current_user, 'policy_create_idempotency', 'TRUNCATE') AS can_truncate
    `);
    expect(appGrants.rows[0]).toEqual({
      can_select: true,
      can_insert_scope: true,
      can_insert_state: true,
      can_update_state: true,
      can_update_fingerprint: false,
      can_delete: false,
      can_truncate: false,
    });

    const client = await appPool!.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [`tenant-${randomUUID()}`],
      );
      await client.query("COMMIT");
      await client.query("BEGIN");
      const context = await client.query<{ tenant_id: string | null }>(
        "SELECT current_setting('agenttrust.tenant_id', true) AS tenant_id",
      );
      expect(context.rows[0]?.tenant_id ?? "").toBe("");
      await client.query("ROLLBACK");
    } finally {
      client.release();
    }
  });

  it("applies all migrations once and verifies checksums and repeat safety", async () => {
    const first = await migrationPool!.query<{
      migration_name: string;
      checksum: string;
    }>(
      `SELECT migration_name, checksum FROM agenttrust_schema_migrations
       ORDER BY migration_name`,
    );
    expect(first.rows).toHaveLength(8);
    expect(first.rows.map((row) => row.migration_name)).toEqual([
      ...migrationNames,
      "0008_policy_create_idempotency.sql",
    ]);
    expect(first.rows.every((row) => /^[a-f0-9]{64}$/.test(row.checksum))).toBe(
      true,
    );
    const migrationSql = await readFile(
      new URL(
        "../migrations/0008_policy_create_idempotency.sql",
        import.meta.url,
      ),
      "utf8",
    );
    expect(first.rows.at(-1)?.checksum).toBe(migrationChecksum(migrationSql));

    await migratePolicyDatabase(migrationPool!);
    const second = await migrationPool!.query(
      "SELECT migration_name FROM agenttrust_schema_migrations",
    );
    expect(second.rows).toHaveLength(8);
  });

  it("migrates a fresh isolated PostgreSQL schema", async () => {
    const schema = `task063_fresh_${randomUUID().replaceAll("-", "")}`;
    await migrationPool!.query(`CREATE SCHEMA ${schema}`);
    const isolatedPool = new Pool({
      connectionString: migrationUrl,
      max: 1,
      connectionTimeoutMillis: 5_000,
      options: `-c search_path=${schema}`,
      application_name: "agenttrust-task-063-fresh-migration-test",
    });
    try {
      await migratePolicyDatabase(isolatedPool);
      const applied = await isolatedPool.query<{
        migration_name: string;
        checksum: string;
      }>(
        `SELECT migration_name, checksum FROM agenttrust_schema_migrations
         ORDER BY migration_name`,
      );
      expect(applied.rows).toHaveLength(8);
      expect(applied.rows.map((row) => row.migration_name)).toEqual([
        ...migrationNames,
        "0008_policy_create_idempotency.sql",
      ]);
      expect(
        await isolatedPool.query(
          "SELECT to_regclass('policy_create_idempotency') AS table_name",
        ),
      ).toMatchObject({ rows: [{ table_name: "policy_create_idempotency" }] });
      await migratePolicyDatabase(isolatedPool);
      const repeated = await isolatedPool.query(
        "SELECT migration_name FROM agenttrust_schema_migrations",
      );
      expect(repeated.rows).toHaveLength(8);
    } finally {
      await isolatedPool.end();
      await migrationPool!.query(`DROP SCHEMA ${schema} CASCADE`);
    }
  });

  it("upgrades schema 0007 transactionally and retries after a migration failure", async () => {
    const schema = `task063_${randomUUID().replaceAll("-", "")}`;
    await migrationPool!.query(`CREATE SCHEMA ${schema}`);
    const isolatedPool = new Pool({
      connectionString: migrationUrl,
      max: 1,
      connectionTimeoutMillis: 5_000,
      options: `-c search_path=${schema}`,
      application_name: "agenttrust-task-063-migration-test",
    });
    try {
      await isolatedPool.query(`
        CREATE TABLE agenttrust_schema_migrations (
          migration_name text PRIMARY KEY,
          checksum text NOT NULL,
          applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
      `);
      for (const migrationName of migrationNames) {
        const sql = await readFile(
          new URL(`../migrations/${migrationName}`, import.meta.url),
          "utf8",
        );
        await isolatedPool.query(sql);
        await isolatedPool.query(
          `INSERT INTO agenttrust_schema_migrations (migration_name, checksum)
           VALUES ($1, $2)`,
          [migrationName, migrationChecksum(sql)],
        );
      }

      await isolatedPool.query("CREATE TABLE migration_collision (id integer)");
      await isolatedPool.query(
        "CREATE INDEX policy_create_idempotency_identity_fk ON migration_collision (id)",
      );
      await expect(migratePolicyDatabase(isolatedPool)).rejects.toThrow();
      const rolledBack = await isolatedPool.query<{
        migration_count: string;
        idempotency_table: string | null;
      }>(`
        SELECT
          (SELECT count(*)::text FROM agenttrust_schema_migrations) AS migration_count,
          to_regclass('policy_create_idempotency') AS idempotency_table
      `);
      expect(rolledBack.rows[0]).toEqual({
        migration_count: "7",
        idempotency_table: null,
      });

      await isolatedPool.query("DROP TABLE migration_collision");
      await migratePolicyDatabase(isolatedPool);
      const upgraded = await isolatedPool.query<{
        migration_name: string;
        checksum: string;
      }>(
        `SELECT migration_name, checksum FROM agenttrust_schema_migrations
         ORDER BY migration_name`,
      );
      expect(upgraded.rows).toHaveLength(8);
      expect(upgraded.rows.at(-1)?.migration_name).toBe(
        "0008_policy_create_idempotency.sql",
      );
    } finally {
      await isolatedPool.end();
      await migrationPool!.query(`DROP SCHEMA ${schema} CASCADE`);
    }
  });

  it("persists policy-create reservation metadata atomically in the repository transaction", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const draft = await newService(
      repository!,
      `policy-${randomUUID()}`,
      () => `event-${randomUUID()}`,
    ).createPolicy(actor(tenantId), policyInput());

    const rawKey = `client-key-${randomUUID()}`;
    const keyFingerprint = fingerprintIdempotencyKey(rawKey);
    const requestBody = JSON.stringify(policyInput("idempotency probe"));
    const secret = Buffer.alloc(32, 43);
    const hmacKeyRing = createHmacKeyRing({
      currentKeyId: "task063-current",
      keys: [
        { id: "task063-current", secret: secret.toString("base64url") },
        {
          id: "task063-historical",
          secret: Buffer.alloc(32, 44).toString("base64url"),
        },
      ],
    });
    const digest = hmacKeyRing.generateDigest(requestBody, "policy.create.v1");

    await repository!.transact(async (transaction) => {
      const membership = await transaction.getActiveMembershipForAuthorization(
        principal.identityId,
        tenantId,
      );
      expect(membership?.role).toBe("owner");
      expect(
        await transaction.attemptPolicyCreateIdempotencyReservation(
          {
            keyFingerprint,
            requestDigest: digest.digest,
            hmacKeyId: digest.keyId,
          },
          1_000,
        ),
      ).toEqual({ status: "RESERVED" });
      expect(
        await transaction.getPolicyCreateIdempotencyReservation(keyFingerprint),
      ).toMatchObject({
        state: "PENDING",
        requestDigest: digest.digest,
        hmacKeyId: digest.keyId,
      });
      await transaction.completePolicyCreateIdempotencyReservation({
        keyFingerprint,
        policyId: draft.definition.policyId,
        policyVersion: 1,
      });
      expect(
        await transaction.getPolicyCreateIdempotencyReservation(keyFingerprint),
      ).toMatchObject({
        state: "COMPLETED",
        policyReference: { policyId: draft.definition.policyId, version: 1 },
      });
    });

    await repository!.transact(async (transaction) => {
      await transaction.getActiveMembershipForAuthorization(
        principal.identityId,
        tenantId,
      );
      expect(
        await transaction.attemptPolicyCreateIdempotencyReservation(
          {
            keyFingerprint,
            requestDigest: digest.digest,
            hmacKeyId: digest.keyId,
          },
          1_000,
        ),
      ).toEqual({ status: "EXISTS" });
      expect(
        await transaction.getPolicyCreateIdempotencyReservation(keyFingerprint),
      ).toMatchObject({
        state: "COMPLETED",
        policyReference: { policyId: draft.definition.policyId, version: 1 },
      });
    });

    const stored = await migrationPool!.query<{
      key_fingerprint: string;
      request_digest: string;
      hmac_key_id: string;
    }>(
      `SELECT key_fingerprint, request_digest, hmac_key_id
       FROM policy_create_idempotency
       WHERE tenant_id = $1 AND identity_id = $2 AND key_fingerprint = $3`,
      [tenantId, principal.identityId, keyFingerprint],
    );
    expect(stored.rows).toHaveLength(1);
    const storedText = JSON.stringify(stored.rows[0]);
    expect(storedText).not.toContain(rawKey);
    expect(storedText).not.toContain(requestBody);
    expect(storedText).not.toContain(secret.toString("base64url"));
    const sensitiveColumns = await migrationPool!.query<{
      column_name: string;
    }>(
      `SELECT column_name FROM information_schema.columns
       WHERE table_schema = current_schema()
         AND table_name = 'policy_create_idempotency'
         AND column_name IN (
           'raw_key', 'idempotency_key', 'request_body', 'secret',
           'hmac_secret', 'response_body'
         )`,
    );
    expect(sensitiveColumns.rows).toEqual([]);

    for (const [operation, state] of [
      ["tenant.create", "PENDING"],
      ["policy.create", "INVALID"],
    ]) {
      await expect(
        migrationPool!.query(
          `INSERT INTO policy_create_idempotency
            (tenant_id, identity_id, operation, operation_version,
             key_fingerprint, request_digest, hmac_key_id, state)
           VALUES ($1, $2, $3, 1, $4, $5, $6, $7)`,
          [
            tenantId,
            principal.identityId,
            operation,
            fingerprintIdempotencyKey(`invalid-${randomUUID()}`),
            digest.digest,
            digest.keyId,
            state,
          ],
        ),
      ).rejects.toMatchObject({ code: "23514" });
    }

    const rolledBackFingerprint = fingerprintIdempotencyKey(
      `rollback-${randomUUID()}`,
    );
    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        await transaction.attemptPolicyCreateIdempotencyReservation(
          {
            keyFingerprint: rolledBackFingerprint,
            requestDigest: digest.digest,
            hmacKeyId: digest.keyId,
          },
          1_000,
        );
        throw new PolicyAuthorizationDenied();
      }),
    ).rejects.toBeInstanceOf(PolicyAuthorizationDenied);
    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        return transaction.getPolicyCreateIdempotencyReservation(
          rolledBackFingerprint,
        );
      }),
    ).resolves.toBeUndefined();

    const incompleteFingerprint = fingerprintIdempotencyKey(
      `incomplete-${randomUUID()}`,
    );
    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        await transaction.attemptPolicyCreateIdempotencyReservation(
          {
            keyFingerprint: incompleteFingerprint,
            requestDigest: digest.digest,
            hmacKeyId: digest.keyId,
          },
          1_000,
        );
      }),
    ).rejects.toBeInstanceOf(PolicyPostgresUnavailable);
    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        return transaction.getPolicyCreateIdempotencyReservation(
          incompleteFingerprint,
        );
      }),
    ).resolves.toBeUndefined();
  });

  it("maps only the intended named policy unique constraints", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    const expectMappedConflict = async (operation: Promise<unknown>) => {
      const error = await operation.then(
        () => undefined,
        (caught: unknown) => caught,
      );
      expect(error).toBeInstanceOf(PolicyRepositoryConflict);
      expect(error).toMatchObject({
        name: "PolicyRepositoryConflict",
        code: "CONFLICT",
        message: "Policy repository concurrency conflict.",
      });
      expect(error).not.toHaveProperty("constraint");
      expect(error).not.toHaveProperty("detail");
    };
    const expectConstraint = async (
      operation: Promise<unknown>,
      constraint: string,
    ) => {
      const error = await operation.then(
        () => undefined,
        (caught: unknown) => caught,
      );
      expect(error).toMatchObject({ code: "23505", constraint });
    };

    const duplicatePolicyId = `policy-${randomUUID()}`;
    await newService(repository!, duplicatePolicyId).createPolicy(
      actor(tenantId),
      policyInput(),
    );
    await expectConstraint(
      migrationPool!.query(
        `INSERT INTO policies
           (tenant_id, policy_id, aggregate_revision, created_by, created_at, updated_at)
         SELECT tenant_id, policy_id, aggregate_revision, created_by, created_at, updated_at
         FROM policies WHERE tenant_id = $1 AND policy_id = $2`,
        [tenantId, duplicatePolicyId],
      ),
      "policies_pkey",
    );
    await expectMappedConflict(
      newService(repository!, duplicatePolicyId).createPolicy(
        actor(tenantId),
        policyInput(),
      ),
    );

    const duplicateEventId = `event-${randomUUID()}`;
    const firstEventPolicyId = `policy-${randomUUID()}`;
    await newService(
      repository!,
      firstEventPolicyId,
      () => duplicateEventId,
    ).createPolicy(actor(tenantId), policyInput());
    await expectConstraint(
      migrationPool!.query(
        `INSERT INTO policy_lifecycle_events
           (event_id, tenant_id, policy_id, version_number, actor_id, action,
            event_timestamp, outcome, revision, aggregate_revision,
            related_version_number, reason_code)
         SELECT event_id, tenant_id, policy_id, version_number, actor_id, action,
                event_timestamp, outcome, revision, aggregate_revision,
                related_version_number, reason_code
         FROM policy_lifecycle_events WHERE event_id = $1`,
        [duplicateEventId],
      ),
      "policy_lifecycle_events_pkey",
    );
    await expectMappedConflict(
      newService(
        repository!,
        `policy-${randomUUID()}`,
        () => duplicateEventId,
      ).createPolicy(actor(tenantId), policyInput()),
    );

    const versionPolicyId = `policy-${randomUUID()}`;
    const versionSuffix = randomUUID().replaceAll("-", "");
    const versionSeedFunction = `task063_seed_version_${versionSuffix}`;
    const versionSeedTrigger = `task063_seed_version_${versionSuffix}`;
    try {
      await migrationPool!.query(`
        CREATE FUNCTION ${versionSeedFunction}() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
        DECLARE actual_constraint text;
        BEGIN
          IF pg_trigger_depth() = 1
            AND NEW.tenant_id = '${tenantId}'
            AND NEW.policy_id = '${versionPolicyId}' THEN
            INSERT INTO public.policy_versions (
              tenant_id, policy_id, version_number, definition, lifecycle_state,
              revision, created_by, last_modified_by, created_at, last_modified_at,
              published_at, superseded_at, disabled_at, publication_reason,
              disable_reason, previous_active_version, superseded_by_version,
              derived_from_version
            ) VALUES (
              NEW.tenant_id, NEW.policy_id, NEW.version_number, NEW.definition,
              NEW.lifecycle_state, NEW.revision, NEW.created_by, NEW.last_modified_by,
              NEW.created_at, NEW.last_modified_at, NEW.published_at, NEW.superseded_at,
              NEW.disabled_at, NEW.publication_reason, NEW.disable_reason,
              NEW.previous_active_version, NEW.superseded_by_version,
              NEW.derived_from_version
            );
            BEGIN
              INSERT INTO public.policy_versions (
                tenant_id, policy_id, version_number, definition, lifecycle_state,
                revision, created_by, last_modified_by, created_at, last_modified_at,
                published_at, superseded_at, disabled_at, publication_reason,
                disable_reason, previous_active_version, superseded_by_version,
                derived_from_version
              ) VALUES (
                NEW.tenant_id, NEW.policy_id, NEW.version_number, NEW.definition,
                NEW.lifecycle_state, NEW.revision, NEW.created_by, NEW.last_modified_by,
                NEW.created_at, NEW.last_modified_at, NEW.published_at, NEW.superseded_at,
                NEW.disabled_at, NEW.publication_reason, NEW.disable_reason,
                NEW.previous_active_version, NEW.superseded_by_version,
                NEW.derived_from_version
              );
            EXCEPTION WHEN unique_violation THEN
              GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
              IF actual_constraint <> 'policy_versions_pkey' THEN
                RAISE EXCEPTION 'unexpected policy version constraint'
                  USING ERRCODE = 'P0001';
              END IF;
              RAISE;
            END;
          END IF;
          RETURN NEW;
        END
        $$
      `);
      await migrationPool!.query(
        `CREATE TRIGGER ${versionSeedTrigger} BEFORE INSERT ON policy_versions
         FOR EACH ROW EXECUTE FUNCTION ${versionSeedFunction}()`,
      );
      await migrationPool!.query(
        "ALTER TABLE policy_versions DISABLE TRIGGER policy_versions_guard",
      );
      await expectMappedConflict(
        newService(repository!, versionPolicyId).createPolicy(
          actor(tenantId),
          policyInput(),
        ),
      );
    } finally {
      await migrationPool!.query(
        "ALTER TABLE policy_versions ENABLE TRIGGER policy_versions_guard",
      );
      await migrationPool!.query(
        `DROP TRIGGER IF EXISTS ${versionSeedTrigger} ON policy_versions`,
      );
      await migrationPool!.query(
        `DROP FUNCTION IF EXISTS ${versionSeedFunction}()`,
      );
    }

    const activePolicyId = `policy-${randomUUID()}`;
    const activeSuffix = randomUUID().replaceAll("-", "");
    const activeIndexFunction = `task063_active_index_${activeSuffix}`;
    const activeIndexTrigger = `task063_active_index_${activeSuffix}`;
    try {
      await migrationPool!.query(`
        CREATE FUNCTION ${activeIndexFunction}() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
        DECLARE actual_constraint text;
        BEGIN
          IF NEW.tenant_id = '${tenantId}'
            AND NEW.policy_id = '${activePolicyId}'
            AND NEW.version_number = 1 THEN
            INSERT INTO public.policy_versions (
              tenant_id, policy_id, version_number, definition, lifecycle_state,
              revision, created_by, last_modified_by, created_at, last_modified_at,
              derived_from_version
            ) VALUES (
              NEW.tenant_id, NEW.policy_id, 2,
              jsonb_set(NEW.definition, '{policyVersion}', to_jsonb('2'::text)),
              'draft', 1, NEW.created_by, NEW.last_modified_by,
              NEW.created_at, NEW.last_modified_at, 1
            );
            UPDATE public.policy_versions
            SET lifecycle_state = 'active',
                revision = revision + 1,
                published_at = clock_timestamp()
            WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id
              AND version_number = 1;
            BEGIN
              UPDATE public.policy_versions
              SET lifecycle_state = 'active',
                  revision = revision + 1,
                  published_at = clock_timestamp()
              WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id
                AND version_number = 2;
            EXCEPTION WHEN unique_violation THEN
              GET STACKED DIAGNOSTICS actual_constraint = CONSTRAINT_NAME;
              IF actual_constraint <> 'policy_versions_one_active_per_policy' THEN
                RAISE EXCEPTION 'unexpected active version constraint'
                  USING ERRCODE = 'P0001';
              END IF;
              RAISE;
            END;
          END IF;
          RETURN NEW;
        END
        $$
      `);
      await migrationPool!.query(
        `CREATE TRIGGER ${activeIndexTrigger} AFTER INSERT ON policy_versions
         FOR EACH ROW EXECUTE FUNCTION ${activeIndexFunction}()`,
      );
      await expectMappedConflict(
        newService(repository!, activePolicyId).createPolicy(
          actor(tenantId),
          policyInput(),
        ),
      );
    } finally {
      await migrationPool!.query(
        `DROP TRIGGER IF EXISTS ${activeIndexTrigger} ON policy_versions`,
      );
      await migrationPool!.query(
        `DROP FUNCTION IF EXISTS ${activeIndexFunction}()`,
      );
    }

    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task063-targeted-conflict",
      keys: [
        {
          id: "task063-targeted-conflict",
          secret: Buffer.alloc(32, 91).toString("base64url"),
        },
      ],
    });
    const keyFingerprint = fingerprintIdempotencyKey(
      `task063-targeted-${randomUUID()}`,
    );
    const digest = keyRing.generateDigest(
      JSON.stringify(policyInput()),
      "policy.create.v1",
    );
    await repository!.transact(async (transaction) => {
      await transaction.getActiveMembershipForAuthorization(
        principal.identityId,
        tenantId,
      );
      const reservation = {
        keyFingerprint,
        requestDigest: digest.digest,
        hmacKeyId: digest.keyId,
      };
      expect(
        await transaction.attemptPolicyCreateIdempotencyReservation(
          reservation,
          1_000,
        ),
      ).toEqual({ status: "RESERVED" });
      expect(
        await transaction.attemptPolicyCreateIdempotencyReservation(
          reservation,
          1_000,
        ),
      ).toEqual({ status: "EXISTS" });
      await transaction.completePolicyCreateIdempotencyReservation({
        keyFingerprint,
        policyId: duplicatePolicyId,
        policyVersion: 1,
      });
    });
  });

  it("creates, replays, and serializes concurrent policy creates in PostgreSQL", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task064-api",
      keys: [
        {
          id: "task064-api",
          secret: Buffer.alloc(32, 64).toString("base64url"),
        },
      ],
    });
    const service = newMembershipService();
    const app = policyCreateApiApp(principal, service, keyRing);
    openApiApps.push(app);
    const url = `/v1/tenants/${tenantId}/policies`;
    const send = (key: string, payload: string) =>
      app.inject({
        method: "POST",
        url,
        headers: {
          authorization: "Bearer integration-token",
          "content-type": "application/json",
          "idempotency-key": key,
        },
        payload,
      });

    const rawKey = `task064-${randomUUID()}`;
    const firstCommand = policyInput("Atomic create");
    const created = await send(rawKey, JSON.stringify(firstCommand));
    expect(created.statusCode).toBe(201);
    expect(created.headers.location).toMatch(
      new RegExp(`^/v1/tenants/${tenantId}/policies/[^/]+/versions/1$`),
    );
    const reference = created.json().policyId;
    const replay = await send(
      rawKey,
      JSON.stringify({
        rules: firstCommand.rules,
        name: firstCommand.name,
      }),
    );
    expect(replay.statusCode).toBe(200);
    expect(replay.headers["idempotency-replayed"]).toBe("true");
    expect(replay.json()).toEqual({
      reference: {
        tenantId,
        policyId: reference,
        versionNumber: 1,
      },
    });
    expect(replay.body).not.toContain("Atomic create");

    const mismatch = await send(
      rawKey,
      '{"name":"Changed command","rules":[]}',
    );
    expect(mismatch.statusCode).toBe(409);
    expect(mismatch.json().error.code).toBe("IDEMPOTENCY_KEY_REUSED");
    expect(mismatch.body).not.toContain(reference);

    const concurrentKey = `task064-${randomUUID()}`;
    const concurrentBody = JSON.stringify(policyInput("Many identical"));
    const identical = await Promise.all(
      Array.from({ length: 8 }, () => send(concurrentKey, concurrentBody)),
    );
    expect(
      identical.filter((response) => response.statusCode === 201),
    ).toHaveLength(1);
    expect(
      identical.filter((response) => response.statusCode === 200),
    ).toHaveLength(7);

    const differingKey = `task064-${randomUUID()}`;
    const differing = await Promise.all(
      Array.from({ length: 8 }, (_, index) =>
        send(
          differingKey,
          JSON.stringify(
            policyInput(
              index % 2 === 0 ? "Concurrent left" : "Concurrent right",
            ),
          ),
        ),
      ),
    );
    expect(
      differing.filter((response) => response.statusCode === 201),
    ).toHaveLength(1);
    expect(
      differing.filter((response) => response.statusCode === 409),
    ).toHaveLength(4);
    expect(
      differing.filter((response) => response.statusCode === 200),
    ).toHaveLength(3);

    const finalState = await migrationPool!.query<{
      policies: string;
      versions: string;
      events: string;
      completed: string;
      pending: string;
    }>(
      `SELECT
         (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
         (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
         (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
         (SELECT count(*)::text FROM policy_create_idempotency
          WHERE tenant_id = $1 AND identity_id = $2 AND state = 'COMPLETED') AS completed,
         (SELECT count(*)::text FROM policy_create_idempotency
          WHERE tenant_id = $1 AND identity_id = $2 AND state = 'PENDING') AS pending`,
      [tenantId, principal.identityId],
    );
    expect(finalState.rows[0]).toEqual({
      policies: "3",
      versions: "3",
      events: "3",
      completed: "3",
      pending: "0",
    });
  });

  it("enforces policy-create authorization for every tenant role through Fastify", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const roles = [
      "owner",
      "admin",
      "policy_manager",
      "developer",
      "auditor",
      "viewer",
    ] as const;
    const principals = await Promise.all(
      roles.map(() =>
        identityRepository!.resolveVerifiedExternalIdentity(externalIdentity()),
      ),
    );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    for (const [index, role] of roles.entries()) {
      await migrationPool!.query(
        `INSERT INTO tenant_memberships
          (tenant_id, identity_id, role, status, revision, created_at, updated_at)
         VALUES ($1, $2, $3, 'active', 1, now(), now())`,
        [tenantId, principals[index]!.identityId, role],
      );
    }

    const principalByToken = new Map(
      principals.map((principal, index) => [
        `Bearer role-${roles[index]}`,
        principal,
      ]),
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task065-role-matrix",
      keys: [
        {
          id: "task065-role-matrix",
          secret: Buffer.alloc(32, 75).toString("base64url"),
        },
      ],
    });
    const app = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader(value) {
            const principal = principalByToken.get(value ?? "");
            if (principal === undefined) {
              throw new AuthenticationRejected();
            }
            return principal;
          },
        },
        hmacKeyRing: keyRing,
        idempotencyReservationWaitMilliseconds: 1_000,
        policyManagementService: newMembershipService(),
      },
    );
    openApiApps.push(app);

    const createdPolicyIds: string[] = [];
    for (const [index, role] of roles.entries()) {
      const response = await app.inject({
        method: "POST",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: {
          authorization: `Bearer role-${role}`,
          "content-type": "application/json",
          "idempotency-key": `task065-${randomUUID()}`,
        },
        payload: JSON.stringify(policyInput(`Role matrix ${role}`)),
      });
      if (role === "auditor" || role === "viewer") {
        expect(response.statusCode).toBe(404);
        expect(response.json().error.code).toBe("RESOURCE_NOT_FOUND");
        expect(response.body).not.toContain(`Role matrix ${role}`);
      } else {
        expect(response.statusCode).toBe(201);
        createdPolicyIds.push(response.json().policyId as string);
      }

      const read = await app.inject({
        method: "GET",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: { authorization: `Bearer role-${roles[index]}` },
      });
      expect(read.statusCode).toBe(200);
      expect(
        (read.json().items as Array<{ policyId: string }>).map(
          (item) => item.policyId,
        ),
      ).toEqual([...createdPolicyIds].sort());
    }

    const persisted = await migrationPool!.query<{
      policies: string;
      versions: string;
      events: string;
      completed: string;
      pending: string;
    }>(
      `SELECT
         (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
         (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
         (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
         (SELECT count(*)::text FROM policy_create_idempotency
          WHERE tenant_id = $1 AND state = 'COMPLETED') AS completed,
         (SELECT count(*)::text FROM policy_create_idempotency
          WHERE tenant_id = $1 AND state = 'PENDING') AS pending`,
      [tenantId],
    );
    expect(persisted.rows[0]).toEqual({
      policies: "4",
      versions: "4",
      events: "4",
      completed: "4",
      pending: "0",
    });
  });

  it("maps semantic policy rejection safely and rolls back its reservation", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task065-semantic-validation",
      keys: [
        {
          id: "task065-semantic-validation",
          secret: Buffer.alloc(32, 76).toString("base64url"),
        },
      ],
    });
    const app = policyCreateApiApp(principal, newMembershipService(), keyRing);
    openApiApps.push(app);
    const rawKey = `task065-${randomUUID()}`;
    const fingerprint = fingerprintIdempotencyKey(rawKey);
    const response = await app.inject({
      method: "POST",
      url: `/v1/tenants/${tenantId}/policies`,
      headers: {
        authorization: "Bearer integration-token",
        "content-type": "application/json",
        "idempotency-key": rawKey,
      },
      payload: JSON.stringify({
        name: "Semantic validation canary",
        rules: [
          {
            ruleId: "unrestricted-allow",
            effect: "ALLOW",
            priority: 1,
            match: {},
          },
        ],
      }),
    });

    expect(response.statusCode).toBe(422);
    expect(response.json().error).toEqual({
      code: "INVALID_POLICY",
      message: "Policy definition is invalid.",
    });
    expect(response.body).not.toContain("Semantic validation canary");
    expect(response.body).not.toContain(rawKey);

    const persisted = await migrationPool!.query<{
      policies: string;
      versions: string;
      events: string;
      reservations: string;
    }>(
      `SELECT
         (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
         (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
         (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
         (SELECT count(*)::text FROM policy_create_idempotency
          WHERE tenant_id = $1 AND identity_id = $2 AND key_fingerprint = $3) AS reservations`,
      [tenantId, principal.identityId, fingerprint],
    );
    expect(persisted.rows[0]).toEqual({
      policies: "0",
      versions: "0",
      events: "0",
      reservations: "0",
    });
  });

  it("returns bounded in-progress conflicts and allows a waiter after rollback", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );

    const lockHolder = new Client({ connectionString: migrationUrl! });
    const lockWaiter = new Client({ connectionString: migrationUrl! });
    try {
      await Promise.all([lockHolder.connect(), lockWaiter.connect()]);
      await lockHolder.query("BEGIN");
      await lockHolder.query(
        "LOCK TABLE policy_create_idempotency IN ACCESS EXCLUSIVE MODE",
      );
      await lockWaiter.query("BEGIN");
      await lockWaiter.query("SET LOCAL lock_timeout = '60ms'");
      let timeoutError: unknown;
      try {
        await lockWaiter.query(
          "INSERT INTO policy_create_idempotency DEFAULT VALUES",
        );
      } catch (error) {
        timeoutError = error;
      }
      expect(timeoutError).toMatchObject({
        code: "55P03",
        routine: "ProcessInterrupts",
        severity: "ERROR",
      });
      await lockWaiter.query("ROLLBACK");
      await lockHolder.query("ROLLBACK");
      const usable = await lockWaiter.query<{ ready: number }>(
        "SELECT 1 AS ready",
      );
      expect(usable.rows[0]?.ready).toBe(1);
    } finally {
      await Promise.allSettled([lockHolder.end(), lockWaiter.end()]);
    }

    const triggerSuffix = randomUUID().replaceAll("-", "");
    const triggerFunction = `task064_slow_policy_${triggerSuffix}`;
    const triggerName = `task064_slow_policy_${triggerSuffix}`;
    await migrationPool!.query(`
      CREATE FUNCTION ${triggerFunction}() RETURNS trigger
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
      BEGIN
        IF NEW.tenant_id = '${tenantId}' THEN
          PERFORM pg_sleep(0.35);
        END IF;
        RETURN NEW;
      END
      $$
    `);
    await migrationPool!.query(
      `CREATE TRIGGER ${triggerName} BEFORE INSERT ON policies
       FOR EACH ROW EXECUTE FUNCTION ${triggerFunction}()`,
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task064-wait",
      keys: [
        {
          id: "task064-wait",
          secret: Buffer.alloc(32, 65).toString("base64url"),
        },
      ],
    });
    const app = policyCreateApiApp(
      principal,
      newMembershipService(),
      keyRing,
      60,
    );
    openApiApps.push(app);
    const key = `task064-${randomUUID()}`;
    const send = () =>
      app.inject({
        method: "POST",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: {
          authorization: "Bearer integration-token",
          "content-type": "application/json",
          "idempotency-key": key,
        },
        payload: JSON.stringify(policyInput("Wait boundary")),
      });
    try {
      const winner = send();
      const insertStartedAt = Date.now();
      let policyInsertObserved = false;
      while (Date.now() - insertStartedAt < 5_000) {
        const activity = await migrationPool!.query<{ active: boolean }>(
          `SELECT EXISTS (
             SELECT 1 FROM pg_stat_activity
             WHERE application_name = 'agenttrust-policy-management'
               AND state = 'active'
               AND query LIKE 'INSERT INTO policies%'
           ) AS active`,
        );
        if (activity.rows[0]?.active) {
          policyInsertObserved = true;
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      expect(policyInsertObserved).toBe(true);
      const bounded = await send();
      expect(bounded.statusCode).toBe(409);
      expect(bounded.json().error.code).toBe("IDEMPOTENCY_REQUEST_IN_PROGRESS");
      const committed = await winner;
      expect(committed.statusCode).toBe(201);
      const replay = await send();
      expect(replay.statusCode).toBe(200);
      expect(replay.headers["idempotency-replayed"]).toBe("true");

      const policyCount = await migrationPool!.query<{ count: string }>(
        `SELECT count(*)::text AS count FROM policy_create_idempotency
         WHERE tenant_id = $1 AND identity_id = $2 AND state = 'COMPLETED'`,
        [tenantId, principal.identityId],
      );
      expect(policyCount.rows[0]?.count).toBe("1");
    } finally {
      await migrationPool!.query(`DROP TRIGGER ${triggerName} ON policies`);
      await migrationPool!.query(`DROP FUNCTION ${triggerFunction}()`);
    }
  });

  it("rolls back a repository transaction after PostgreSQL statement_timeout", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );

    const suffix = randomUUID().replaceAll("-", "");
    const triggerFunction = `task063_statement_timeout_${suffix}`;
    const triggerName = `task063_statement_timeout_${suffix}`;
    let timeoutRepository:
      ReturnType<typeof createPolicyPostgresRepository> | undefined;
    try {
      await migrationPool!.query(`
        CREATE FUNCTION ${triggerFunction}() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
        BEGIN
          IF NEW.tenant_id = '${tenantId}' THEN
            PERFORM pg_sleep(3);
          END IF;
          RETURN NEW;
        END
        $$
      `);
      await migrationPool!.query(
        `CREATE TRIGGER ${triggerName} BEFORE INSERT ON policies
         FOR EACH ROW EXECUTE FUNCTION ${triggerFunction}()`,
      );

      const timeoutUrl = new URL(databaseUrl!);
      timeoutUrl.searchParams.set("options", "-c statement_timeout=1000ms");
      timeoutRepository = createPolicyPostgresRepository({
        connectionString: timeoutUrl.toString(),
        maxConnections: 1,
      });
      const keyRing = createHmacKeyRing({
        currentKeyId: "task063-statement-timeout",
        keys: [
          {
            id: "task063-statement-timeout",
            secret: Buffer.alloc(32, 92).toString("base64url"),
          },
        ],
      });
      const app = policyCreateApiApp(
        principal,
        newMembershipService(timeoutRepository),
        keyRing,
      );
      openApiApps.push(app);
      const key = `task063-timeout-${randomUUID()}`;
      const payload = JSON.stringify(policyInput("Statement timeout rollback"));
      const send = () =>
        app.inject({
          method: "POST",
          url: `/v1/tenants/${tenantId}/policies`,
          headers: {
            authorization: "Bearer integration-token",
            "content-type": "application/json",
            "idempotency-key": key,
          },
          payload,
        });

      const timedOut = await send();
      expect(timedOut.statusCode).toBe(503);
      expect(timedOut.json().error).toEqual({
        code: "SERVICE_UNAVAILABLE",
        message: "Policy service is unavailable.",
      });
      expect(timedOut.body).not.toContain("statement_timeout");
      expect(timedOut.body).not.toContain(tenantId);

      const persisted = await migrationPool!.query<{
        policies: string;
        versions: string;
        events: string;
        reservations: string;
      }>(
        `SELECT
           (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
           (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
           (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
           (SELECT count(*)::text FROM policy_create_idempotency
            WHERE tenant_id = $1 AND identity_id = $2) AS reservations`,
        [tenantId, principal.identityId],
      );
      expect(persisted.rows[0]).toEqual({
        policies: "0",
        versions: "0",
        events: "0",
        reservations: "0",
      });

      await migrationPool!.query(`DROP TRIGGER ${triggerName} ON policies`);
      await migrationPool!.query(`DROP FUNCTION ${triggerFunction}()`);
      const retry = await send();
      expect(retry.statusCode).toBe(201);
      const completed = await migrationPool!.query<{ state: string }>(
        `SELECT state FROM policy_create_idempotency
         WHERE tenant_id = $1 AND identity_id = $2`,
        [tenantId, principal.identityId],
      );
      expect(completed.rows).toEqual([{ state: "COMPLETED" }]);
    } finally {
      await migrationPool!.query(
        `DROP TRIGGER IF EXISTS ${triggerName} ON policies`,
      );
      await migrationPool!.query(
        `DROP FUNCTION IF EXISTS ${triggerFunction}()`,
      );
      await timeoutRepository?.close();
    }
  }, 15_000);

  it("observes a PostgreSQL-generated serialization failure across synchronized sessions", async () => {
    const tableName = `task063_serializable_${randomUUID().replaceAll("-", "")}`;
    const first = new Client({ connectionString: migrationUrl! });
    const second = new Client({ connectionString: migrationUrl! });
    let releaseReadBarrier!: () => void;
    const readBarrier = new Promise<void>((resolve) => {
      releaseReadBarrier = resolve;
    });
    let readers = 0;
    const signalRead = () => {
      readers += 1;
      if (readers === 2) {
        releaseReadBarrier();
      }
    };
    const runWriteSkew = async (client: Client, rowId: number) => {
      await client.query("BEGIN");
      try {
        await client.query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE");
        await client.query("SET LOCAL statement_timeout = '5s'");
        const observed = await client.query<{ remaining: string }>(
          `SELECT count(*)::text AS remaining
           FROM public.${tableName} WHERE enabled`,
        );
        expect(observed.rows[0]?.remaining).toBe("2");
        signalRead();
        await readBarrier;
        await client.query(
          `UPDATE public.${tableName} SET enabled = false WHERE id = $1`,
          [rowId],
        );
        await client.query("COMMIT");
        return undefined;
      } catch (error) {
        await client.query("ROLLBACK");
        return error;
      }
    };

    try {
      await migrationPool!.query(`
        CREATE TABLE public.${tableName} (
          id integer PRIMARY KEY,
          enabled boolean NOT NULL
        )
      `);
      await migrationPool!.query(
        `INSERT INTO public.${tableName} (id, enabled) VALUES (1, true), (2, true)`,
      );
      await Promise.all([first.connect(), second.connect()]);
      const outcomes = await Promise.all([
        runWriteSkew(first, 1),
        runWriteSkew(second, 2),
      ]);
      const failures = outcomes.filter((outcome) => outcome !== undefined);
      expect(outcomes.filter((outcome) => outcome === undefined)).toHaveLength(
        1,
      );
      expect(failures).toHaveLength(1);
      expect(failures[0]).toMatchObject({ code: "40001" });
      const enabled = await migrationPool!.query<{ count: string }>(
        `SELECT count(*)::text AS count FROM public.${tableName} WHERE enabled`,
      );
      expect(enabled.rows[0]?.count).toBe("1");
    } finally {
      await Promise.allSettled([first.end(), second.end()]);
      await migrationPool!.query(`DROP TABLE IF EXISTS public.${tableName}`);
    }
  }, 15_000);

  it("does not classify trigger-raised SQLSTATE 55P03 as a timeout", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );

    const suffix = randomUUID().replaceAll("-", "");
    const triggerFunction = `task064_55p03_${suffix}`;
    const triggerName = `task064_55p03_${suffix}`;
    await migrationPool!.query(`
      CREATE FUNCTION ${triggerFunction}() RETURNS trigger
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
      BEGIN
        IF NEW.tenant_id = '${tenantId}' THEN
          RAISE SQLSTATE '55P03' USING MESSAGE = 'localized lock wait message';
        END IF;
        RETURN NEW;
      END
      $$
    `);
    await migrationPool!.query(
      `CREATE TRIGGER ${triggerName} BEFORE INSERT ON policy_create_idempotency
       FOR EACH ROW EXECUTE FUNCTION ${triggerFunction}()`,
    );

    const keyRing = createHmacKeyRing({
      currentKeyId: "task064-localized-timeout",
      keys: [
        {
          id: "task064-localized-timeout",
          secret: Buffer.alloc(32, 73).toString("base64url"),
        },
      ],
    });
    const policyBody = policyInput();
    const digest = keyRing.generateDigest(
      JSON.stringify(policyBody),
      "policy.create.v1",
    );
    const rawKey = `task064-${randomUUID()}`;
    const keyFingerprint = fingerprintIdempotencyKey(rawKey);

    try {
      let triggerError: unknown;
      try {
        await migrationPool!.query(
          `INSERT INTO policy_create_idempotency (
             tenant_id, identity_id, operation, operation_version,
             key_fingerprint, request_digest, hmac_key_id, state
           ) VALUES ($1, $2, 'policy.create', 1, $3, $4, $5, 'PENDING')`,
          [
            tenantId,
            principal.identityId,
            keyFingerprint,
            digest.digest,
            digest.keyId,
          ],
        );
      } catch (error) {
        triggerError = error;
      }
      expect(triggerError).toMatchObject({
        code: "55P03",
        routine: "exec_stmt_raise",
        severity: "ERROR",
      });
      const app = policyCreateApiApp(
        principal,
        newMembershipService(),
        keyRing,
        1_000,
      );
      openApiApps.push(app);
      const response = await app.inject({
        method: "POST",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: {
          authorization: "Bearer integration-token",
          "content-type": "application/json",
          "idempotency-key": rawKey,
        },
        payload: JSON.stringify(policyBody),
      });
      expect(response.statusCode).toBe(503);
      expect(response.json().error.code).toBe("SERVICE_UNAVAILABLE");
      expect(response.body).not.toContain("localized lock wait message");
    } finally {
      await migrationPool!.query(
        `DROP TRIGGER ${triggerName} ON policy_create_idempotency`,
      );
      await migrationPool!.query(`DROP FUNCTION ${triggerFunction}()`);
    }

    const remaining = await migrationPool!.query<{ count: string }>(
      `SELECT count(*)::text AS count FROM policy_create_idempotency
       WHERE tenant_id = $1 AND identity_id = $2 AND key_fingerprint = $3`,
      [tenantId, principal.identityId, keyFingerprint],
    );
    expect(remaining.rows[0]?.count).toBe("0");

    const retryApp = openApiApps.at(-1)!;
    const retry = await retryApp.inject({
      method: "POST",
      url: `/v1/tenants/${tenantId}/policies`,
      headers: {
        authorization: "Bearer integration-token",
        "content-type": "application/json",
        "idempotency-key": rawKey,
      },
      payload: JSON.stringify(policyBody),
    });
    expect(retry.statusCode).toBe(201);
  });

  it("allows an independent waiter to create after the reservation winner rolls back", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const suffix = randomUUID().replaceAll("-", "");
    const sequenceName = `task064_rollback_${suffix}`;
    const triggerFunction = `task064_rollback_${suffix}`;
    const triggerName = `task064_rollback_${suffix}`;
    await migrationPool!.query(`CREATE SEQUENCE ${sequenceName}`);
    await migrationPool!.query(`
      CREATE FUNCTION ${triggerFunction}() RETURNS trigger
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
      BEGIN
        IF NEW.tenant_id = '${tenantId}' AND nextval('${sequenceName}') = 1 THEN
          PERFORM pg_sleep(1.0);
          RAISE EXCEPTION 'injected first-writer failure'
            USING ERRCODE = 'P0001';
        END IF;
        RETURN NEW;
      END
      $$
    `);
    await migrationPool!.query(
      `CREATE TRIGGER ${triggerName} BEFORE INSERT ON policy_lifecycle_events
       FOR EACH ROW EXECUTE FUNCTION ${triggerFunction}()`,
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task064-winner-rollback",
      keys: [
        {
          id: "task064-winner-rollback",
          secret: Buffer.alloc(32, 69).toString("base64url"),
        },
      ],
    });
    const app = policyCreateApiApp(
      principal,
      newMembershipService(),
      keyRing,
      1_000,
    );
    openApiApps.push(app);
    const key = `task064-${randomUUID()}`;
    const send = () =>
      app.inject({
        method: "POST",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: {
          authorization: "Bearer integration-token",
          "content-type": "application/json",
          "idempotency-key": key,
        },
        payload: JSON.stringify(policyInput("Wait after rollback")),
      });
    try {
      const firstWriter = send();
      const insertStartedAt = Date.now();
      let eventInsertObserved = false;
      while (Date.now() - insertStartedAt < 5_000) {
        const activity = await migrationPool!.query<{ active: boolean }>(
          `SELECT EXISTS (
             SELECT 1 FROM pg_stat_activity
             WHERE application_name = 'agenttrust-policy-management'
               AND state = 'active'
               AND query LIKE 'INSERT INTO policy_lifecycle_events%'
           ) AS active`,
        );
        if (activity.rows[0]?.active) {
          eventInsertObserved = true;
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      if (!eventInsertObserved) {
        const earlyResponse = await firstWriter;
        throw new Error(
          `First create completed before the lifecycle trigger was observed (${earlyResponse.statusCode}).`,
        );
      }
      const waitingWriter = send();
      const [rolledBack, committed] = await Promise.all([
        firstWriter,
        waitingWriter,
      ]);
      expect(rolledBack.statusCode).toBe(503);
      expect(rolledBack.body).not.toContain("injected first-writer failure");
      expect(committed.statusCode).toBe(201);
      const state = await migrationPool!.query<{
        policies: string;
        versions: string;
        events: string;
        completed: string;
        pending: string;
      }>(
        `SELECT
           (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
           (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
           (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
           (SELECT count(*)::text FROM policy_create_idempotency
            WHERE tenant_id = $1 AND identity_id = $2 AND state = 'COMPLETED') AS completed,
           (SELECT count(*)::text FROM policy_create_idempotency
            WHERE tenant_id = $1 AND identity_id = $2 AND state = 'PENDING') AS pending`,
        [tenantId, principal.identityId],
      );
      expect(state.rows[0]).toEqual({
        policies: "1",
        versions: "1",
        events: "1",
        completed: "1",
        pending: "0",
      });
    } finally {
      await migrationPool!.query(
        `DROP TRIGGER ${triggerName} ON policy_lifecycle_events`,
      );
      await migrationPool!.query(`DROP FUNCTION ${triggerFunction}()`);
      await migrationPool!.query(`DROP SEQUENCE ${sequenceName}`);
    }
  }, 15_000);

  it("rolls back each create write when PostgreSQL rejects that stage", async () => {
    const failureStages = [
      { table: "policies", operation: "INSERT" },
      { table: "policy_versions", operation: "INSERT" },
      { table: "policy_lifecycle_events", operation: "INSERT" },
      { table: "policy_create_idempotency", operation: "UPDATE" },
    ] as const;
    const keyRing = createHmacKeyRing({
      currentKeyId: "task064-failures",
      keys: [
        {
          id: "task064-failures",
          secret: Buffer.alloc(32, 66).toString("base64url"),
        },
      ],
    });

    for (const stage of failureStages) {
      const tenantId = `tenant-${randomUUID()}`;
      const principal =
        await identityRepository!.resolveVerifiedExternalIdentity(
          externalIdentity(),
        );
      await migrationPool!.query(
        "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
        [tenantId],
      );
      await migrationPool!.query(
        `INSERT INTO tenant_memberships
          (tenant_id, identity_id, role, status, revision, created_at, updated_at)
         VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
        [tenantId, principal.identityId],
      );
      const suffix = randomUUID().replaceAll("-", "");
      const triggerFunction = `task064_fail_${suffix}`;
      const triggerName = `task064_fail_${suffix}`;
      await migrationPool!.query(`
        CREATE FUNCTION ${triggerFunction}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          IF NEW.tenant_id = '${tenantId}' THEN
            RAISE EXCEPTION 'injected database failure'
              USING ERRCODE = 'P0001';
          END IF;
          RETURN NEW;
        END
        $$
      `);
      await migrationPool!.query(
        `CREATE TRIGGER ${triggerName} BEFORE ${stage.operation} ON ${stage.table}
         FOR EACH ROW EXECUTE FUNCTION ${triggerFunction}()`,
      );
      const app = policyCreateApiApp(
        principal,
        newMembershipService(),
        keyRing,
      );
      openApiApps.push(app);
      try {
        const response = await app.inject({
          method: "POST",
          url: `/v1/tenants/${tenantId}/policies`,
          headers: {
            authorization: "Bearer integration-token",
            "content-type": "application/json",
            "idempotency-key": `task064-${randomUUID()}`,
          },
          payload: JSON.stringify(policyInput(`Failure at ${stage.table}`)),
        });
        expect(response.statusCode).toBe(503);
        expect(response.body).not.toContain("injected database failure");
        const state = await migrationPool!.query<{
          policies: string;
          versions: string;
          events: string;
          records: string;
        }>(
          `SELECT
             (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
             (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
             (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
             (SELECT count(*)::text FROM policy_create_idempotency
              WHERE tenant_id = $1 AND identity_id = $2) AS records`,
          [tenantId, principal.identityId],
        );
        expect(state.rows[0]).toEqual({
          policies: "0",
          versions: "0",
          events: "0",
          records: "0",
        });
      } finally {
        await migrationPool!.query(
          `DROP TRIGGER ${triggerName} ON ${stage.table}`,
        );
        await migrationPool!.query(`DROP FUNCTION ${triggerFunction}()`);
      }
    }
  });

  it("fails closed and rolls back when PostgreSQL terminates the active create connection", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const suffix = randomUUID().replaceAll("-", "");
    const triggerFunction = `task064_disconnect_${suffix}`;
    const triggerName = `task064_disconnect_${suffix}`;
    await migrationPool!.query(`
      CREATE FUNCTION ${triggerFunction}() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.tenant_id = '${tenantId}' THEN
          PERFORM pg_sleep(10);
        END IF;
        RETURN NEW;
      END
      $$
    `);
    await migrationPool!.query(
      `CREATE TRIGGER ${triggerName} BEFORE INSERT ON policies
       FOR EACH ROW EXECUTE FUNCTION ${triggerFunction}()`,
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task064-disconnect",
      keys: [
        {
          id: "task064-disconnect",
          secret: Buffer.alloc(32, 70).toString("base64url"),
        },
      ],
    });
    const app = policyCreateApiApp(principal, newMembershipService(), keyRing);
    openApiApps.push(app);
    try {
      const request = app.inject({
        method: "POST",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: {
          authorization: "Bearer integration-token",
          "content-type": "application/json",
          "idempotency-key": `task064-${randomUUID()}`,
        },
        payload: JSON.stringify(policyInput("Connection loss")),
      });
      const queryStartedAt = Date.now();
      let backendPid: number | undefined;
      while (Date.now() - queryStartedAt < 5_000) {
        const activity = await migrationPool!.query<{ pid: number }>(
          `SELECT pid FROM pg_stat_activity
           WHERE application_name = 'agenttrust-policy-management'
             AND state = 'active'
             AND query LIKE 'INSERT INTO policies%'
           LIMIT 1`,
        );
        backendPid = activity.rows[0]?.pid;
        if (backendPid !== undefined) break;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      expect(backendPid).toBeDefined();
      const terminated = await migrationPool!.query<{ terminated: boolean }>(
        "SELECT pg_terminate_backend($1) AS terminated",
        [backendPid],
      );
      expect(terminated.rows[0]?.terminated).toBe(true);
      const response = await request;
      expect(response.statusCode).toBe(503);
      expect(response.body).not.toContain("Connection loss");
      const state = await migrationPool!.query<{
        policies: string;
        versions: string;
        events: string;
        records: string;
      }>(
        `SELECT
           (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
           (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
           (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
           (SELECT count(*)::text FROM policy_create_idempotency
            WHERE tenant_id = $1 AND identity_id = $2) AS records`,
        [tenantId, principal.identityId],
      );
      expect(state.rows[0]).toEqual({
        policies: "0",
        versions: "0",
        events: "0",
        records: "0",
      });
    } finally {
      await migrationPool!.query(`DROP TRIGGER ${triggerName} ON policies`);
      await migrationPool!.query(`DROP FUNCTION ${triggerFunction}()`);
    }
  });

  it("rechecks replay authorization and fails closed for unavailable historical HMAC keys", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const otherTenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      `INSERT INTO tenants (tenant_id, status)
       VALUES ($1, 'active'), ($2, 'active')`,
      [tenantId, otherTenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'developer', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const originalRing = createHmacKeyRing({
      currentKeyId: "task064-historical",
      keys: [
        {
          id: "task064-historical",
          secret: Buffer.alloc(32, 67).toString("base64url"),
        },
      ],
    });
    const service = newMembershipService();
    const originalApp = policyCreateApiApp(principal, service, originalRing);
    openApiApps.push(originalApp);
    const key = `task064-${randomUUID()}`;
    const request = (
      app: ReturnType<typeof buildApp>,
      tenant: string,
      idempotencyKey: string,
    ) =>
      app.inject({
        method: "POST",
        url: `/v1/tenants/${tenant}/policies`,
        headers: {
          authorization: "Bearer integration-token",
          "content-type": "application/json",
          "idempotency-key": idempotencyKey,
        },
        payload: JSON.stringify(policyInput("Developer policy")),
      });

    const created = await request(originalApp, tenantId, key);
    expect(created.statusCode).toBe(201);
    expect((await request(originalApp, tenantId, key)).statusCode).toBe(200);
    const crossTenant = await request(originalApp, otherTenantId, key);
    expect(crossTenant.statusCode).toBe(404);
    expect(crossTenant.body).not.toContain(created.json().policyId);

    const unavailableRing = createHmacKeyRing({
      currentKeyId: "task064-current",
      keys: [
        {
          id: "task064-current",
          secret: Buffer.alloc(32, 68).toString("base64url"),
        },
      ],
    });
    const unavailableApp = policyCreateApiApp(
      principal,
      service,
      unavailableRing,
    );
    openApiApps.push(unavailableApp);
    const missingHistorical = await request(unavailableApp, tenantId, key);
    expect(missingHistorical.statusCode).toBe(503);
    expect(missingHistorical.body).not.toContain(created.json().policyId);

    await migrationPool!.query(
      `UPDATE tenant_memberships
       SET role = 'auditor', revision = revision + 1, updated_at = now()
       WHERE tenant_id = $1 AND identity_id = $2`,
      [tenantId, principal.identityId],
    );
    const revokedPermission = await request(originalApp, tenantId, key);
    expect(revokedPermission.statusCode).toBe(404);
    expect(revokedPermission.body).not.toContain(created.json().policyId);
    const deniedCreate = await request(
      originalApp,
      tenantId,
      `task064-${randomUUID()}`,
    );
    expect(deniedCreate.statusCode).toBe(404);

    await migrationPool!.query(
      `UPDATE tenant_memberships
       SET status = 'revoked', revision = revision + 1, updated_at = now()
       WHERE tenant_id = $1 AND identity_id = $2`,
      [tenantId, principal.identityId],
    );
    const revokedReplay = await request(originalApp, tenantId, key);
    expect(revokedReplay.statusCode).toBe(404);
    const finalRows = await migrationPool!.query<{
      policies: string;
      versions: string;
      events: string;
      completed: string;
    }>(
      `SELECT
         (SELECT count(*)::text FROM policies WHERE tenant_id = $1) AS policies,
         (SELECT count(*)::text FROM policy_versions WHERE tenant_id = $1) AS versions,
         (SELECT count(*)::text FROM policy_lifecycle_events WHERE tenant_id = $1) AS events,
         (SELECT count(*)::text FROM policy_create_idempotency
          WHERE tenant_id = $1 AND identity_id = $2 AND state = 'COMPLETED') AS completed`,
      [tenantId, principal.identityId],
    );
    expect(finalRows.rows[0]).toEqual({
      policies: "1",
      versions: "1",
      events: "1",
      completed: "1",
    });
  });

  it("does not disclose a stale resource reference during replay", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const keyRing = createHmacKeyRing({
      currentKeyId: "task064-stale-reference",
      keys: [
        {
          id: "task064-stale-reference",
          secret: Buffer.alloc(32, 71).toString("base64url"),
        },
      ],
    });
    const app = policyCreateApiApp(principal, newMembershipService(), keyRing);
    openApiApps.push(app);
    const key = `task064-${randomUUID()}`;
    const send = () =>
      app.inject({
        method: "POST",
        url: `/v1/tenants/${tenantId}/policies`,
        headers: {
          authorization: "Bearer integration-token",
          "content-type": "application/json",
          "idempotency-key": key,
        },
        payload: JSON.stringify(policyInput("Stale reference policy")),
      });
    const created = await send();
    expect(created.statusCode).toBe(201);
    const policyId = created.json().policyId as string;
    const stalePolicyId = `policy-stale-${randomUUID()}`;
    try {
      await migrationPool!.query(
        "ALTER TABLE policy_create_idempotency DISABLE TRIGGER ALL",
      );
      await migrationPool!.query(
        `UPDATE policy_create_idempotency
         SET policy_id = $1
         WHERE tenant_id = $2 AND identity_id = $3 AND state = 'COMPLETED'`,
        [stalePolicyId, tenantId, principal.identityId],
      );
      await migrationPool!.query(
        "ALTER TABLE policy_create_idempotency ENABLE TRIGGER ALL",
      );

      const staleReplay = await send();
      expect(staleReplay.statusCode).toBe(500);
      expect(staleReplay.json().error.code).toBe("INTERNAL_ERROR");
      expect(staleReplay.body).not.toContain(stalePolicyId);
      expect(staleReplay.body).not.toContain(policyId);
    } finally {
      await migrationPool!.query(
        "ALTER TABLE policy_create_idempotency DISABLE TRIGGER ALL",
      );
      await migrationPool!.query(
        `UPDATE policy_create_idempotency
         SET policy_id = $1
         WHERE tenant_id = $2 AND identity_id = $3 AND state = 'COMPLETED'`,
        [policyId, tenantId, principal.identityId],
      );
      await migrationPool!.query(
        "ALTER TABLE policy_create_idempotency ENABLE TRIGGER ALL",
      );
    }
  });

  it("maps unrelated database failures to unavailable, not repository conflicts", async () => {
    const tenantId = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'owner', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );

    const duplicatePolicyId = `policy-${randomUUID()}`;
    await newService(repository!, duplicatePolicyId).createPolicy(
      actor(tenantId),
      policyInput(),
    );
    await expect(
      newService(repository!, duplicatePolicyId).createPolicy(
        actor(tenantId),
        policyInput(),
      ),
    ).rejects.toBeInstanceOf(PolicyRepositoryConflict);

    const unrelatedIndexName = `audit_unrelated_unique_${randomUUID().replaceAll("-", "")}`;
    const uniqueActorId = `audit-actor-${randomUUID()}`;
    await migrationPool!.query(
      `CREATE UNIQUE INDEX "${unrelatedIndexName}"
       ON policies (created_by)
       WHERE created_by = '${uniqueActorId}'`,
    );
    try {
      const uniqueActor = { actorId: uniqueActorId, tenantId };
      await newService(repository!).createPolicy(uniqueActor, policyInput());
      const unrelatedUniqueError = await newService(repository!)
        .createPolicy(uniqueActor, policyInput())
        .then(
          () => undefined,
          (error: unknown) => error,
        );
      expect(unrelatedUniqueError).toBeInstanceOf(PolicyPostgresUnavailable);
      expect(unrelatedUniqueError).toMatchObject({
        name: "PolicyPostgresUnavailable",
        code: "PERSISTENCE_UNAVAILABLE",
        message: "Policy persistence is unavailable.",
      });
      expect(unrelatedUniqueError).not.toHaveProperty("constraint");
      expect(unrelatedUniqueError).not.toHaveProperty("detail");
      expect(unrelatedUniqueError).not.toHaveProperty("table");
    } finally {
      await migrationPool!.query(
        `DROP INDEX IF EXISTS "${unrelatedIndexName}"`,
      );
    }

    const ring = createHmacKeyRing({
      currentKeyId: "error-classification",
      keys: [
        {
          id: "error-classification",
          secret: Buffer.alloc(32, 46).toString("base64url"),
        },
      ],
    });
    const digest = ring.generateDigest(
      JSON.stringify(policyInput()),
      "policy.create.v1",
    );
    const foreignKeyFingerprint = fingerprintIdempotencyKey(
      `foreign-key-${randomUUID()}`,
    );
    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        await transaction.attemptPolicyCreateIdempotencyReservation(
          {
            keyFingerprint: foreignKeyFingerprint,
            requestDigest: digest.digest,
            hmacKeyId: digest.keyId,
          },
          1_000,
        );
        await transaction.completePolicyCreateIdempotencyReservation({
          keyFingerprint: foreignKeyFingerprint,
          policyId: `policy-missing-${randomUUID()}`,
          policyVersion: 1,
        });
      }),
    ).rejects.toBeInstanceOf(PolicyPostgresUnavailable);

    const incompleteFingerprint = fingerprintIdempotencyKey(
      `check-constraint-${randomUUID()}`,
    );
    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        await transaction.attemptPolicyCreateIdempotencyReservation(
          {
            keyFingerprint: incompleteFingerprint,
            requestDigest: digest.digest,
            hmacKeyId: digest.keyId,
          },
          1_000,
        );
      }),
    ).rejects.toBeInstanceOf(PolicyPostgresUnavailable);

    for (const postgresShapedError of [
      Object.assign(new Error("synthetic PostgreSQL failure"), {
        code: "23505",
        constraint: "unrelated_unique_constraint",
      }),
      ...["23503", "23514", "23502", "23P01", "40001", "40P01", "57014"].map(
        (code) =>
          Object.assign(new Error("synthetic PostgreSQL failure"), { code }),
      ),
      Object.assign(new Error("canceling statement due to lock timeout"), {
        code: "55P03",
      }),
    ]) {
      const sanitizedError = await repository!
        .transact(async () => {
          throw postgresShapedError;
        })
        .then(
          () => undefined,
          (error: unknown) => error,
        );
      expect(sanitizedError).toBeInstanceOf(PolicyPostgresUnavailable);
      expect(sanitizedError).toMatchObject({
        name: "PolicyPostgresUnavailable",
        code: "PERSISTENCE_UNAVAILABLE",
        message: "Policy persistence is unavailable.",
      });
      expect(sanitizedError).not.toHaveProperty("constraint");
      expect(sanitizedError).not.toHaveProperty("detail");
      expect(sanitizedError).not.toHaveProperty("table");
    }

    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        return transaction.getPolicyCreateIdempotencyReservation(
          foreignKeyFingerprint,
        );
      }),
    ).resolves.toBeUndefined();
    await expect(
      repository!.transact(async (transaction) => {
        await transaction.getActiveMembershipForAuthorization(
          principal.identityId,
          tenantId,
        );
        return transaction.getPolicyCreateIdempotencyReservation(
          incompleteFingerprint,
        );
      }),
    ).resolves.toBeUndefined();
  });

  it("enforces idempotency RLS for tenant and identity contexts", async () => {
    const tenantA = `tenant-${randomUUID()}`;
    const tenantB = `tenant-${randomUUID()}`;
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    await migrationPool!.query(
      `INSERT INTO tenants (tenant_id, status)
       VALUES ($1, 'active'), ($2, 'active')`,
      [tenantA, tenantB],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $3, 'owner', 'active', 1, now(), now()),
              ($2, $3, 'owner', 'active', 1, now(), now())`,
      [tenantA, tenantB, principal.identityId],
    );
    const fingerprint = fingerprintIdempotencyKey(`rls-key-${randomUUID()}`);
    const ring = createHmacKeyRing({
      currentKeyId: "task063-rls",
      keys: [
        {
          id: "task063-rls",
          secret: Buffer.alloc(32, 45).toString("base64url"),
        },
      ],
    });
    const digest = ring.generateDigest('{"name":"rls"}', "policy.create.v1");
    const draft = await newService(
      repository!,
      `policy-${randomUUID()}`,
      () => `event-${randomUUID()}`,
    ).createPolicy(actor(tenantA), policyInput("RLS policy"));
    await repository!.transact(async (transaction) => {
      await transaction.getActiveMembershipForAuthorization(
        principal.identityId,
        tenantA,
      );
      await transaction.attemptPolicyCreateIdempotencyReservation(
        {
          keyFingerprint: fingerprint,
          requestDigest: digest.digest,
          hmacKeyId: digest.keyId,
        },
        1_000,
      );
      await transaction.completePolicyCreateIdempotencyReservation({
        keyFingerprint: fingerprint,
        policyId: draft.definition.policyId,
        policyVersion: 1,
      });
    });

    const client = await appPool!.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [tenantA],
      );
      await client.query(
        "SELECT set_config('agenttrust.identity_id', $1, true)",
        [principal.identityId],
      );
      const own = await client.query(
        `SELECT key_fingerprint FROM policy_create_idempotency
         WHERE tenant_id = $1 AND key_fingerprint = $2`,
        [tenantA, fingerprint],
      );
      const crossTenant = await client.query(
        `SELECT key_fingerprint FROM policy_create_idempotency
         WHERE tenant_id = $1 AND key_fingerprint = $2`,
        [tenantB, fingerprint],
      );
      expect(own.rows).toHaveLength(1);
      expect(crossTenant.rows).toHaveLength(0);
      await client.query("ROLLBACK");
    } finally {
      client.release();
    }

    for (const context of [
      { tenant: undefined, identity: principal.identityId },
      { tenant: tenantA, identity: undefined },
    ]) {
      const missingContextClient = await appPool!.connect();
      try {
        await missingContextClient.query("BEGIN");
        if (context.tenant !== undefined) {
          await missingContextClient.query(
            "SELECT set_config('agenttrust.tenant_id', $1, true)",
            [context.tenant],
          );
        }
        if (context.identity !== undefined) {
          await missingContextClient.query(
            "SELECT set_config('agenttrust.identity_id', $1, true)",
            [context.identity],
          );
        }
        const hidden = await missingContextClient.query(
          `SELECT key_fingerprint FROM policy_create_idempotency
           WHERE tenant_id = $1 AND key_fingerprint = $2`,
          [tenantA, fingerprint],
        );
        expect(hidden.rows).toHaveLength(0);
        await expect(
          missingContextClient.query(
            `INSERT INTO policy_create_idempotency
              (tenant_id, identity_id, operation, operation_version,
               key_fingerprint, request_digest, hmac_key_id, state)
             VALUES ($1, $2, 'policy.create', 1, $3, $4, $5, 'PENDING')`,
            [
              tenantA,
              principal.identityId,
              fingerprintIdempotencyKey(`missing-context-${randomUUID()}`),
              digest.digest,
              digest.keyId,
            ],
          ),
        ).rejects.toMatchObject({ code: "42501" });
        await missingContextClient.query("ROLLBACK");
      } finally {
        missingContextClient.release();
      }
    }
  });

  it("creates identities only after verification and never grants implicit membership", async () => {
    const external = externalIdentity();
    const first =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    const again =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    expect(first.identityId).toBe(again.identityId);
    expect(first.memberships).toEqual([]);

    const anotherSubject =
      await identityRepository!.resolveVerifiedExternalIdentity({
        ...external,
        subject: `${external.subject}-other`,
      });
    expect(anotherSubject.identityId).not.toBe(first.identityId);
    expect(anotherSubject.memberships).toEqual([]);
  });

  it("returns only active memberships for active tenants and identities", async () => {
    const external = externalIdentity();
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    const tenantId = `tenant-${randomUUID()}`;
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'developer', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const active =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    expect(active.memberships).toEqual([
      { tenantId, role: "developer", status: "active" },
    ]);

    await migrationPool!.query(
      `UPDATE tenant_memberships SET status = 'suspended', revision = revision + 1,
         updated_at = clock_timestamp()
       WHERE tenant_id = $1 AND identity_id = $2`,
      [tenantId, principal.identityId],
    );
    expect(
      (await identityRepository!.resolveVerifiedExternalIdentity(external))
        .memberships,
    ).toEqual([]);

    await migrationPool!.query(
      `UPDATE tenant_memberships SET status = 'active', revision = revision + 1,
         updated_at = clock_timestamp()
       WHERE tenant_id = $1 AND identity_id = $2`,
      [tenantId, principal.identityId],
    );
    await migrationPool!.query(
      "UPDATE tenants SET status = 'inactive' WHERE tenant_id = $1",
      [tenantId],
    );
    expect(
      (await identityRepository!.resolveVerifiedExternalIdentity(external))
        .memberships,
    ).toEqual([]);

    await migrationPool!.query(
      "UPDATE external_identities SET status = 'suspended' WHERE identity_id = $1",
      [principal.identityId],
    );
    await expect(
      identityRepository!.resolveVerifiedExternalIdentity(external),
    ).rejects.toBeInstanceOf(AuthenticationRejected);
  });

  it("enforces RLS for identities, tenants, and memberships with the app role", async () => {
    const first =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    const second =
      await identityRepository!.resolveVerifiedExternalIdentity(
        externalIdentity(),
      );
    const tenantA = `tenant-${randomUUID()}`;
    const tenantB = `tenant-${randomUUID()}`;
    for (const tenantId of [tenantA, tenantB]) {
      await migrationPool!.query(
        "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
        [tenantId],
      );
    }
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'viewer', 'active', 1, now(), now()),
              ($3, $4, 'owner', 'active', 1, now(), now())`,
      [tenantA, first.identityId, tenantB, second.identityId],
    );

    const appIdentity = await appPool!.query<{
      rol_super: boolean;
      rol_bypassrls: boolean;
    }>(
      `SELECT r.rolsuper AS rol_super, r.rolbypassrls AS rol_bypassrls
       FROM pg_roles r WHERE r.rolname = current_user`,
    );
    expect(appIdentity.rows[0]).toEqual({
      rol_super: false,
      rol_bypassrls: false,
    });

    const relations = await appPool!.query<{
      relname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>(
      `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
       FROM pg_class c
       WHERE c.relname IN (
         'external_identities', 'tenants', 'tenant_memberships'
       )`,
    );
    expect(relations.rows).toHaveLength(3);
    expect(
      relations.rows.every(
        (row) => row.relrowsecurity && row.relforcerowsecurity,
      ),
    ).toBe(true);

    const client = await appPool!.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.identity_id', $1, true)",
        [first.identityId],
      );
      await client.query(
        "SELECT set_config('agenttrust.external_issuer', $1, true)",
        [first.issuer],
      );
      await client.query(
        "SELECT set_config('agenttrust.external_subject', $1, true)",
        [first.subject],
      );
      const otherIdentity = await client.query(
        "SELECT identity_id FROM external_identities WHERE identity_id = $1",
        [second.identityId],
      );
      const otherMembership = await client.query(
        "SELECT tenant_id FROM tenant_memberships WHERE identity_id = $1",
        [second.identityId],
      );
      const otherTenant = await client.query(
        "SELECT tenant_id FROM tenants WHERE tenant_id = $1",
        [tenantB],
      );
      expect(otherIdentity.rows).toEqual([]);
      expect(otherMembership.rows).toEqual([]);
      expect(otherTenant.rows).toEqual([]);
      await client.query("SAVEPOINT marker_guard");
      await expect(
        client.query(
          `UPDATE tenant_memberships SET lock_marker = true
           WHERE tenant_id = $1 AND identity_id = $2`,
          [tenantA, first.identityId],
        ),
      ).rejects.toMatchObject({ code: "23514" });
      await client.query("ROLLBACK TO SAVEPOINT marker_guard");
      await client.query("SAVEPOINT role_privilege");
      await expect(
        client.query(
          `UPDATE tenant_memberships SET role = 'owner'
           WHERE tenant_id = $1 AND identity_id = $2`,
          [tenantA, first.identityId],
        ),
      ).rejects.toMatchObject({ code: "42501" });
      await client.query("ROLLBACK TO SAVEPOINT role_privilege");
      await client.query("COMMIT");

      await client.query("BEGIN");
      const leakedContext = await client.query(
        "SELECT identity_id FROM external_identities",
      );
      expect(leakedContext.rows).toEqual([]);
      await client.query("ROLLBACK");
    } finally {
      client.release();
    }
  });

  it("enforces database-backed roles and rejects a caller-selected foreign tenant", async () => {
    const external = externalIdentity();
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    const tenantA = `tenant-${randomUUID()}`;
    const tenantB = `tenant-${randomUUID()}`;
    await migrationPool!.query(
      `INSERT INTO tenants (tenant_id, status)
       VALUES ($1, 'active'), ($2, 'active')`,
      [tenantA, tenantB],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'developer', 'active', 1, now(), now())`,
      [tenantA, principal.identityId],
    );

    const developer = newService(
      repository!,
      `policy-${randomUUID()}`,
      () => `event-${randomUUID()}`,
      new MembershipPolicyAuthorization(),
    );
    const developerActor = createPolicyActorContext(principal, tenantA);
    const draft = await developer.createPolicy(developerActor, policyInput());
    await expect(
      developer.publish(developerActor, draft.definition.policyId, 1, 1, 1),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });
    expect(
      (await developer.getVersion(developerActor, draft.definition.policyId, 1))
        .lifecycle.state,
    ).toBe("draft");
    const events = await developer.listEvents(
      developerActor,
      draft.definition.policyId,
    );
    expect(
      events.filter((event) => event.outcome === "SUCCEEDED"),
    ).toHaveLength(1);

    const forgedTenant = createPolicyActorContext(principal, tenantB);
    await expect(
      developer.createPolicy(forgedTenant, policyInput()),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });
    const tenantBPolicies = await migrationPool!.query<{ count: number }>(
      "SELECT count(*)::int AS count FROM policies WHERE tenant_id = $1",
      [tenantB],
    );
    expect(tenantBPolicies.rows[0]?.count).toBe(0);
  });

  it("authenticates /v1/me with a real JWT and restricted-role membership lookup", async () => {
    const external = externalIdentity();
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    const tenants: [string, string] = [
      `tenant-${randomUUID()}`,
      `tenant-${randomUUID()}`,
    ];
    for (const tenantId of tenants) {
      await migrationPool!.query(
        "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
        [tenantId],
      );
    }
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'developer', 'active', 1, now(), now()),
              ($3, $2, 'auditor', 'active', 1, now(), now())`,
      [tenants[0], principal.identityId, tenants[1]],
    );

    const keyPair = await generateKeyPair("RS256");
    const jwk = await exportJWK(keyPair.publicKey);
    jwk.kid = "api-integration-key";
    jwk.alg = "RS256";
    jwk.use = "sig";
    const jwksServer = createServer((_request, response) => {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((resolve) =>
      jwksServer.listen(0, "127.0.0.1", resolve),
    );
    const address = jwksServer.address();
    if (address === null || typeof address === "string") {
      throw new Error("Could not start API integration JWKS server.");
    }

    try {
      const authenticator = createIdentityAuthenticator({
        verifier: createJwtAccessTokenVerifier({
          issuer: external.issuer,
          audience: "agenttrust-api",
          jwksUrl: new URL(`http://127.0.0.1:${address.port}/jwks`),
          clockToleranceSeconds: 0,
          maxTokenAgeSeconds: 3600,
        }),
        repository: identityRepository!,
      });
      const app = buildApp(
        { logger: false },
        { identityAuthenticator: authenticator },
      );
      openApiApps.push(app);
      const now = Math.floor(Date.now() / 1000);
      const token = await new SignJWT({})
        .setProtectedHeader({
          alg: "RS256",
          kid: "api-integration-key",
          typ: "at+jwt",
        })
        .setIssuer(external.issuer)
        .setAudience("agenttrust-api")
        .setSubject(external.subject)
        .setIssuedAt(now)
        .setExpirationTime(now + 600)
        .sign(keyPair.privateKey);

      const authenticated = await app.inject({
        method: "GET",
        url: "/v1/me",
        headers: { authorization: `Bearer ${token}` },
      });
      expect(authenticated.statusCode).toBe(200);
      expect(authenticated.json().memberships).toEqual(
        [
          { tenantId: tenants[0], role: "developer", status: "active" },
          { tenantId: tenants[1], role: "auditor", status: "active" },
        ].sort((left, right) => left.tenantId.localeCompare(right.tenantId)),
      );
      expect(authenticated.body).not.toContain(token);

      const noMembershipToken = await new SignJWT({})
        .setProtectedHeader({
          alg: "RS256",
          kid: "api-integration-key",
          typ: "at+jwt",
        })
        .setIssuer(external.issuer)
        .setAudience("agenttrust-api")
        .setSubject(`no-membership-${randomUUID()}`)
        .setIssuedAt(now)
        .setExpirationTime(now + 600)
        .sign(keyPair.privateKey);
      const noMembership = await app.inject({
        method: "GET",
        url: "/v1/me",
        headers: { authorization: `Bearer ${noMembershipToken}` },
      });
      expect(noMembership.statusCode).toBe(200);
      expect(noMembership.json().memberships).toEqual([]);
    } finally {
      await new Promise<void>((resolve, reject) =>
        jwksServer.close((error) => (error ? reject(error) : resolve())),
      );
    }
  });

  it("serializes membership revocation against an authorized policy publication", async () => {
    const external = externalIdentity();
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    const tenantId = `tenant-${randomUUID()}`;
    await migrationPool!.query(
      "INSERT INTO tenants (tenant_id, status) VALUES ($1, 'active')",
      [tenantId],
    );
    await migrationPool!.query(
      `INSERT INTO tenant_memberships
        (tenant_id, identity_id, role, status, revision, created_at, updated_at)
       VALUES ($1, $2, 'policy_manager', 'active', 1, now(), now())`,
      [tenantId, principal.identityId],
    );
    const actorContext = createPolicyActorContext(principal, tenantId);
    const baseAuthorization = new MembershipPolicyAuthorization();
    let signalAuthorizationLocked!: () => void;
    const locked = new Promise<void>((resolve) => {
      signalAuthorizationLocked = resolve;
    });
    let releaseAuthorization!: () => void;
    const continueAuthorization = new Promise<void>((resolve) => {
      releaseAuthorization = resolve;
    });
    const gatedAuthorization: PolicyAuthorizationPort = {
      async authorize(actor, request, transaction) {
        await baseAuthorization.authorize(actor, request, transaction);
        if (request.permission === "policy:publish") {
          signalAuthorizationLocked();
          await continueAuthorization;
        }
      },
    };
    const service = newService(
      repository!,
      `policy-${randomUUID()}`,
      () => `event-${randomUUID()}`,
      gatedAuthorization,
    );
    const draft = await service.createPolicy(actorContext, policyInput());
    const publishing = service.publish(
      actorContext,
      draft.definition.policyId,
      1,
      1,
      1,
    );
    await locked;
    let revocationFinished = false;
    const revocation = migrationPool!
      .query(
        `UPDATE tenant_memberships SET status = 'revoked',
         revision = revision + 1, updated_at = clock_timestamp()
       WHERE tenant_id = $1 AND identity_id = $2`,
        [tenantId, principal.identityId],
      )
      .then(() => {
        revocationFinished = true;
      });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(revocationFinished).toBe(false);
    releaseAuthorization();
    const published = await publishing;
    await revocation;
    expect(published.lifecycle.state).toBe("active");

    const deniedService = newService(
      repository!,
      `policy-${randomUUID()}`,
      () => `event-${randomUUID()}`,
      new MembershipPolicyAuthorization(),
    );
    await expect(
      deniedService.createPolicy(actorContext, policyInput()),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });
    const policyCount = await migrationPool!.query<{ count: number }>(
      "SELECT count(*)::int AS count FROM policies WHERE tenant_id = $1",
      [tenantId],
    );
    expect(policyCount.rows[0]?.count).toBe(1);
  });

  it("atomically rejects a policy change without its lifecycle event", async () => {
    const owner = actor();
    const service = newService();
    const draft = await createDraft(service, owner);
    const client = await appPool!.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [owner.tenantId],
      );
      await client.query(
        `UPDATE policy_versions SET lifecycle_state = 'active',
           revision = revision + 1, published_at = now()
         WHERE tenant_id = $1 AND policy_id = $2 AND version_number = 1`,
        [owner.tenantId, draft.definition.policyId],
      );
      await expect(client.query("COMMIT")).rejects.toMatchObject({
        code: "23514",
      });
      await client.query("ROLLBACK");
    } finally {
      client.release();
    }

    expect(
      (await service.getVersion(owner, draft.definition.policyId, 1)).lifecycle
        .state,
    ).toBe("draft");
    const aggregate = await repository!.transact(async (transaction) =>
      transaction.getAggregateRevision(
        owner.tenantId,
        draft.definition.policyId,
      ),
    );
    expect(aggregate).toBe(1);
  });

  it("uses a non-owner role subject to forced row-level security", async () => {
    const identity = await appPool!.query<{
      rol_super: boolean;
      rol_bypassrls: boolean;
    }>(
      `SELECT r.rolsuper AS rol_super, r.rolbypassrls AS rol_bypassrls
       FROM pg_roles r WHERE r.rolname = current_user`,
    );
    expect(identity.rows[0]).toEqual({
      rol_super: false,
      rol_bypassrls: false,
    });

    const relations = await appPool!.query<{
      relname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>(
      `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
       FROM pg_class c
       WHERE c.relname IN ('policies', 'policy_versions', 'policy_lifecycle_events')`,
    );
    expect(relations.rows).toHaveLength(3);
    expect(
      relations.rows.every(
        (row) => row.relrowsecurity && row.relforcerowsecurity,
      ),
    ).toBe(true);
  });

  it("persists versions, publication, supersession, disable, and rollback history", async () => {
    const owner = actor();
    const service = newService();
    const firstDraft = await createDraft(service, owner);
    const firstActive = await service.publish(
      owner,
      firstDraft.definition.policyId,
      1,
      firstDraft.lifecycle.revision,
      1,
    );
    const secondDraft = await service.createVersion(
      owner,
      firstDraft.definition.policyId,
      1,
      2,
    );
    const updatedDraft = await service.updateDraft(
      owner,
      firstDraft.definition.policyId,
      2,
      secondDraft.lifecycle.revision,
      3,
      policyInput("Second version"),
    );
    const secondActive = await service.publish(
      owner,
      firstDraft.definition.policyId,
      2,
      updatedDraft.lifecycle.revision,
      4,
    );
    const versions = await service.listVersions(
      owner,
      firstDraft.definition.policyId,
    );

    expect(firstActive.lifecycle.state).toBe("active");
    expect(secondActive.lifecycle.state).toBe("active");
    expect(versions.map((version) => version.lifecycle.state)).toEqual([
      "superseded",
      "active",
    ]);
    expect(versions[0]?.definition.name).toBe("Integration policy");
    expect(versions[0]?.definition.policyVersion).toBe("1");
    expect(
      await service.listEvents(owner, firstDraft.definition.policyId),
    ).toHaveLength(8);

    const rollbackDraft = await service.rollback(
      owner,
      firstDraft.definition.policyId,
      1,
      5,
      "ROLLBACK",
    );
    expect(rollbackDraft.lifecycle.versionNumber).toBe(3);
    expect(rollbackDraft.lifecycle.derivedFromVersion).toBe(1);
    expect(rollbackDraft.definition.name).toBe("Integration policy");

    const disabled = await service.disable(
      owner,
      firstDraft.definition.policyId,
      2,
      secondActive.lifecycle.revision,
      6,
      "SECURITY_CONCERN",
    );
    expect(disabled.lifecycle.state).toBe("disabled");
    expect(
      await service.listVersions(owner, firstDraft.definition.policyId),
    ).toHaveLength(3);
    await expect(
      service.getActivePolicyForEvaluation(
        owner,
        firstDraft.definition.policyId,
      ),
    ).rejects.toMatchObject({ code: "NO_ACTIVE_POLICY" });

    const connection = await appPool!.connect();
    try {
      await connection.query("BEGIN");
      await connection.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [owner.tenantId],
      );
      const aggregate = await connection.query<{ aggregate_revision: number }>(
        `SELECT aggregate_revision FROM policies
         WHERE tenant_id = $1 AND policy_id = $2`,
        [owner.tenantId, firstDraft.definition.policyId],
      );
      expect(aggregate.rows[0]?.aggregate_revision).toBe(7);
      await connection.query("COMMIT");
    } finally {
      connection.release();
    }
  });

  it("rejects stale draft updates and competing updates through aggregate locks", async () => {
    const owner = actor();
    const service = newService();
    const draft = await createDraft(service, owner);
    const competing = await Promise.allSettled([
      service.updateDraft(
        owner,
        draft.definition.policyId,
        1,
        1,
        1,
        policyInput("Update A"),
      ),
      service.updateDraft(
        owner,
        draft.definition.policyId,
        1,
        1,
        1,
        policyInput("Update B"),
      ),
    ]);
    expect(
      competing.filter((result) => result.status === "fulfilled"),
    ).toHaveLength(1);
    expect(
      competing.filter((result) => result.status === "rejected"),
    ).toHaveLength(1);
    const current = await service.getVersion(
      owner,
      draft.definition.policyId,
      1,
    );
    expect(current.lifecycle.revision).toBe(2);
    await expect(
      service.updateDraft(
        owner,
        draft.definition.policyId,
        1,
        1,
        2,
        policyInput("Stale update"),
      ),
    ).rejects.toMatchObject({ code: "CONFLICT" });

    const denyingService = new PolicyManagementService({
      repository: repository!,
      authorization: {
        async authorize() {
          throw new PolicyAuthorizationDenied();
        },
      },
      policyIds: { nextPolicyId: () => `unused-${randomUUID()}` },
      eventIds: { nextEventId: () => `event-${randomUUID()}` },
      clock: { now: () => new Date() },
    });
    await expect(
      denyingService.publish(owner, draft.definition.policyId, 1, 2, 2),
    ).rejects.toMatchObject({ code: "AUTHORIZATION_DENIED" });
    expect(
      (await service.getVersion(owner, draft.definition.policyId, 1)).lifecycle
        .state,
    ).toBe("draft");
    expect(
      (await service.listEvents(owner, draft.definition.policyId)).at(-1)
        ?.outcome,
    ).toBe("DENIED");
  });

  it("allocates only the next version under competing creation attempts", async () => {
    const owner = actor();
    const service = newService();
    const draft = await createDraft(service, owner);
    const creations = await Promise.allSettled([
      service.createVersion(owner, draft.definition.policyId, 1, 1),
      service.createVersion(owner, draft.definition.policyId, 1, 1),
    ]);

    expect(
      creations.filter((result) => result.status === "fulfilled"),
    ).toHaveLength(1);
    expect(
      (await service.listVersions(owner, draft.definition.policyId)).map(
        (version) => version.lifecycle.versionNumber,
      ),
    ).toEqual([1, 2]);
    await expect(
      newService(repository!, draft.definition.policyId).createPolicy(
        owner,
        policyInput(),
      ),
    ).rejects.toMatchObject({ code: "CONFLICT" });
  });

  it("serializes competing publications and leaves exactly one active version", async () => {
    const owner = actor();
    const repoA = createPolicyPostgresRepository({
      connectionString: databaseUrl!,
      maxConnections: 1,
    });
    const repoB = createPolicyPostgresRepository({
      connectionString: databaseUrl!,
      maxConnections: 1,
    });
    try {
      const policyId = `policy-${randomUUID()}`;
      const serviceA = newService(repoA, policyId);
      const serviceB = newService(repoB, policyId);
      const draft = await createDraft(serviceA, owner);
      const results = await Promise.allSettled([
        serviceA.publish(owner, draft.definition.policyId, 1, 1, 1),
        serviceB.publish(owner, draft.definition.policyId, 1, 1, 1),
      ]);
      expect(
        results.filter((result) => result.status === "fulfilled"),
      ).toHaveLength(1);
      expect(
        (await serviceA.listVersions(owner, draft.definition.policyId)).filter(
          (version) => version.lifecycle.state === "active",
        ),
      ).toHaveLength(1);
      expect(draft.lifecycle.state).toBe("draft");
    } finally {
      await repoA.close();
      await repoB.close();
    }
  });

  it("rolls back state and events if event insertion fails", async () => {
    const owner = actor();
    const duplicateEventId = `event-${randomUUID()}`;
    const service = newService(
      repository!,
      `policy-${randomUUID()}`,
      () => duplicateEventId,
    );
    const draft = await createDraft(service, owner);
    let publishError: unknown;
    try {
      await service.publish(owner, draft.definition.policyId, 1, 1, 1);
    } catch (error) {
      publishError = error;
    }
    expect(publishError).toMatchObject({ code: "CONFLICT" });
    expect(
      (await service.getVersion(owner, draft.definition.policyId, 1)).lifecycle
        .state,
    ).toBe("draft");
    expect(
      await service.listEvents(owner, draft.definition.policyId),
    ).toHaveLength(1);
  });

  it("isolates tenant reads, updates, publication, disabling, and event queries", async () => {
    const tenantA = actor();
    const tenantB = actor();
    const sharedPolicyId = `policy-${randomUUID()}`;
    const serviceA = newService(repository!, sharedPolicyId);
    const serviceB = newService(repository!, sharedPolicyId);
    const draftB = await createDraft(serviceB, tenantB);
    const activeB = await serviceB.publish(
      tenantB,
      sharedPolicyId,
      1,
      draftB.lifecycle.revision,
      1,
    );

    await expect(
      serviceA.getVersion(tenantA, sharedPolicyId, 1),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(
      serviceA.updateDraft(tenantA, sharedPolicyId, 1, 1, 1, policyInput()),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(
      serviceA.publish(tenantA, sharedPolicyId, 1, 1, 1),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(
      serviceA.disable(
        tenantA,
        sharedPolicyId,
        1,
        activeB.lifecycle.revision,
        1,
        "SECURITY_CONCERN",
      ),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    expect(await serviceA.listEvents(tenantA, sharedPolicyId)).toEqual([]);
    expect(await serviceB.listEvents(tenantB, sharedPolicyId)).toHaveLength(3);

    const connection = await appPool!.connect();
    try {
      await connection.query("BEGIN");
      await connection.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [tenantA.tenantId],
      );
      const crossTenantRead = await connection.query(
        "SELECT policy_id FROM policies WHERE tenant_id = $1 AND policy_id = $2",
        [tenantB.tenantId, sharedPolicyId],
      );
      expect(crossTenantRead.rows).toEqual([]);
      await expect(
        connection.query(
          `INSERT INTO policy_versions
            (tenant_id, policy_id, version_number, definition, lifecycle_state,
             revision, created_by, last_modified_by, created_at, last_modified_at)
           VALUES ($1, $2, 1, $3::jsonb, 'draft', 1, $4, $4, now(), now())`,
          [
            tenantA.tenantId,
            sharedPolicyId,
            JSON.stringify({
              schemaVersion: "1",
              policyId: sharedPolicyId,
              policyVersion: "1",
              tenantId: tenantA.tenantId,
              name: "cross-tenant",
              rules: [],
            }),
            tenantA.actorId,
          ],
        ),
      ).rejects.toMatchObject({ code: "23503" });
      await connection.query("ROLLBACK");
    } finally {
      connection.release();
    }
  });

  it("does not leak transaction-local tenant context through a pooled connection", async () => {
    const owner = actor();
    const service = newService();
    const draft = await createDraft(service, owner);
    const connection = await appPool!.connect();
    try {
      await connection.query("BEGIN");
      await connection.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [owner.tenantId],
      );
      const scoped = await connection.query(
        "SELECT count(*)::int AS count FROM policies WHERE tenant_id = $1",
        [owner.tenantId],
      );
      expect(scoped.rows[0]?.count).toBe(1);
      await connection.query("COMMIT");

      await connection.query("BEGIN");
      const unscoped = await connection.query(
        "SELECT count(*)::int AS count FROM policies",
      );
      expect(unscoped.rows[0]?.count).toBe(0);
      await connection.query("ROLLBACK");
    } finally {
      connection.release();
    }
    expect(draft.lifecycle.state).toBe("draft");
  });

  it("enforces active uniqueness, immutable published definitions, and append-only events", async () => {
    const owner = actor();
    const service = newService();
    const draft = await createDraft(service, owner);
    await service.publish(owner, draft.definition.policyId, 1, 1, 1);
    const versionTwo = await service.createVersion(
      owner,
      draft.definition.policyId,
      1,
      2,
    );
    const client = await appPool!.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [owner.tenantId],
      );
      await expect(
        client.query(
          `UPDATE policy_versions
           SET definition = jsonb_set(definition, '{name}', '"tampered"'),
               revision = revision + 1
           WHERE tenant_id = $1 AND policy_id = $2 AND version_number = 1`,
          [owner.tenantId, draft.definition.policyId],
        ),
      ).rejects.toBeDefined();
      await client.query("ROLLBACK");

      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [owner.tenantId],
      );
      await expect(
        client.query(
          `UPDATE policy_versions
           SET lifecycle_state = 'active', revision = revision + 1,
               published_at = now()
           WHERE tenant_id = $1 AND policy_id = $2 AND version_number = 2`,
          [owner.tenantId, draft.definition.policyId],
        ),
      ).rejects.toMatchObject({ code: "23505" });
      await client.query("ROLLBACK");

      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [owner.tenantId],
      );
      const event = (
        await service.listEvents(owner, draft.definition.policyId)
      )[0]!;
      await expect(
        client.query(
          "UPDATE policy_lifecycle_events SET actor_id = $1 WHERE event_id = $2",
          ["tampered", event.eventId],
        ),
      ).rejects.toBeDefined();
      await client.query("ROLLBACK");

      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('agenttrust.tenant_id', $1, true)",
        [owner.tenantId],
      );
      await expect(
        client.query(
          `UPDATE policy_versions SET lifecycle_state = 'invalid',
             revision = revision + 1
           WHERE tenant_id = $1 AND policy_id = $2 AND version_number = 2`,
          [owner.tenantId, draft.definition.policyId],
        ),
      ).rejects.toMatchObject({ code: "23514" });
      await client.query("ROLLBACK");
    } finally {
      client.release();
    }
    expect(versionTwo.lifecycle.state).toBe("draft");

    const versionTwoActive = await service.publish(
      owner,
      draft.definition.policyId,
      2,
      versionTwo.lifecycle.revision,
      3,
    );
    await service.disable(
      owner,
      draft.definition.policyId,
      2,
      versionTwoActive.lifecycle.revision,
      4,
      "SECURITY_CONCERN",
    );
    for (const versionNumber of [1, 2]) {
      const historicalUpdate = await appPool!.connect();
      try {
        await historicalUpdate.query("BEGIN");
        await historicalUpdate.query(
          "SELECT set_config('agenttrust.tenant_id', $1, true)",
          [owner.tenantId],
        );
        await expect(
          historicalUpdate.query(
            `UPDATE policy_versions
             SET definition = jsonb_set(definition, '{name}', '"tampered"'),
                 revision = revision + 1
             WHERE tenant_id = $1 AND policy_id = $2 AND version_number = $3`,
            [owner.tenantId, draft.definition.policyId, versionNumber],
          ),
        ).rejects.toMatchObject({ code: "23514" });
        await historicalUpdate.query("ROLLBACK");
      } finally {
        historicalUpdate.release();
      }
    }
  });

  it("creates a tenant and owner atomically through the PostgreSQL repository", async () => {
    const external = externalIdentity();
    const principal =
      await identityRepository!.resolveVerifiedExternalIdentity(external);
    const tenant = await tenantRepository!.createTenant(principal, {
      displayName: "Phase 1.5 Tenant",
      description: "Atomic onboarding test",
    });

    expect(tenant.status).toBe("active");
    expect(tenant.displayName).toBe("Phase 1.5 Tenant");
    const memberships = await tenantRepository!.listMemberships(
      principal,
      tenant.tenantId,
    );
    expect(memberships).toEqual([
      {
        tenantId: tenant.tenantId,
        identityId: principal.identityId,
        role: "owner",
        status: "active",
        revision: 1,
      },
    ]);
  });

  it("rejects malformed configuration and maps database errors without exposing details", async () => {
    const unavailableRepository = createPolicyPostgresRepository({
      connectionString:
        "postgresql://agenttrust_app:secret@127.0.0.1:1/agenttrust",
      maxConnections: 1,
    });
    const service = newService(unavailableRepository);
    await expect(
      service.createPolicy(actor(), policyInput()),
    ).rejects.toMatchObject({
      code: "PERSISTENCE_UNAVAILABLE",
      message: "Policy persistence is unavailable.",
    });
    await unavailableRepository.close();
    expect(() =>
      createPolicyPostgresRepository({
        connectionString:
          "postgres://agenttrust_app:secret@localhost/agenttrust",
        maxConnections: 0,
      }),
    ).toThrow("POLICY_POSTGRES_POOL_SIZE");
  });
});
