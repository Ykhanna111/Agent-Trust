import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  PolicyAuthorizationDenied,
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
} from "@agenttrust/identity";
import {
  createIdentityAuthenticator,
  createJwtAccessTokenVerifier,
} from "@agenttrust/identity";
import { buildApp } from "../../../apps/api/src/app.js";
import { Pool } from "pg";
import {
  createPolicyPostgresRepository,
  createPolicyPostgresIdentityRepository,
  migratePolicyDatabase,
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
): PolicyManagementService {
  return new PolicyManagementService({
    repository: repo,
    authorization,
    policyIds: { nextPolicyId: () => policyId },
    eventIds: { nextEventId: eventId },
    clock: { now: () => new Date() },
  });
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

  it("applies a fresh migration once and verifies repeat-safe tracking", async () => {
    const first = await migrationPool!.query<{
      migration_name: string;
      checksum: string;
    }>(
      `SELECT migration_name, checksum FROM agenttrust_schema_migrations
       ORDER BY migration_name`,
    );
    expect(first.rows).toHaveLength(7);
    expect(first.rows.map((row) => row.migration_name)).toEqual([
      "0001_policy_store.sql",
      "0002_identity_tenant_membership.sql",
      "0003_membership_lock_capabilities.sql",
      "0004_tenant_membership_onboarding.sql",
      "0005_tenant_insert_compatibility.sql",
      "0006_tenant_membership_rls_context.sql",
      "0007_tenant_membership_roster_rls.sql",
    ]);
    expect(first.rows.every((row) => /^[a-f0-9]{64}$/.test(row.checksum))).toBe(
      true,
    );

    await migratePolicyDatabase(migrationPool!);
    const second = await migrationPool!.query(
      "SELECT migration_name FROM agenttrust_schema_migrations",
    );
    expect(second.rows).toHaveLength(7);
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
