import { randomUUID } from "node:crypto";
import type {
  TenantMembershipRepresentation,
  TenantPermission,
  TenantRepresentation,
  TenantRole,
  VerifiedPrincipal,
} from "@agenttrust/identity";
import { isTenantRole, roleAllows } from "@agenttrust/identity";
import { Pool, type PoolClient } from "pg";
import {
  parsePolicyPostgresConfig,
  type PolicyPostgresConfig,
} from "./config.js";

export type CreateTenantInput = {
  displayName: string;
  description?: string;
};

export type MembershipCreateInput = {
  identityId: string;
  role: Exclude<TenantRole, "owner">;
};

export type MembershipUpdateInput =
  | {
      operation: "change_role";
      role: Exclude<TenantRole, "owner">;
      revision: number;
    }
  | { operation: "suspend"; revision: number }
  | { operation: "reactivate"; revision: number }
  | { operation: "revoke"; revision: number };

export type TenantRecord = TenantRepresentation;
export type TenantMembershipRecord = TenantMembershipRepresentation;

export class TenantPostgresConflict extends Error {
  constructor(
    public readonly code:
      | "STALE_REVISION"
      | "DUPLICATE"
      | "INVALID_TRANSITION"
      | "OWNER_PROTECTED"
      | "UNKNOWN_IDENTITY",
  ) {
    super(code);
    this.name = "TenantPostgresConflict";
  }
}

export class TenantPostgresDenied extends Error {
  constructor() {
    super("Tenant operation denied.");
    this.name = "TenantPostgresDenied";
  }
}

export class TenantPostgresUnavailable extends Error {
  constructor() {
    super("Tenant persistence is unavailable.");
    this.name = "TenantPostgresUnavailable";
  }
}

export interface TenantPostgresRepository {
  createTenant(
    principal: VerifiedPrincipal,
    input: CreateTenantInput,
  ): Promise<TenantRecord>;
  getTenant(
    principal: VerifiedPrincipal,
    tenantId: string,
  ): Promise<TenantRecord>;
  listMemberships(
    principal: VerifiedPrincipal,
    tenantId: string,
  ): Promise<TenantMembershipRecord[]>;
  createMembership(
    principal: VerifiedPrincipal,
    tenantId: string,
    input: MembershipCreateInput,
  ): Promise<TenantMembershipRecord>;
  updateMembership(
    principal: VerifiedPrincipal,
    tenantId: string,
    identityId: string,
    input: MembershipUpdateInput,
  ): Promise<TenantMembershipRecord>;
  close(): Promise<void>;
}

type IdentityRow = { identity_id: string; status: string };
type TenantRow = {
  tenant_id: string;
  display_name: string;
  description: string | null;
  status: "active" | "inactive";
};
type MembershipRow = {
  tenant_id: string;
  identity_id: string;
  role: string;
  status: "active" | "suspended" | "revoked";
  revision: number;
};

export function createTenantPostgresRepository(
  input: PolicyPostgresConfig | NodeJS.ProcessEnv = parsePolicyPostgresConfig(),
): TenantPostgresRepository {
  const parsed: PolicyPostgresConfig =
    "connectionString" in input && typeof input.connectionString === "string"
      ? (input as PolicyPostgresConfig)
      : parsePolicyPostgresConfig(input as NodeJS.ProcessEnv);
  const pool = new Pool({
    connectionString: parsed.connectionString,
    max: parsed.maxConnections,
    connectionTimeoutMillis: 5_000,
    idleTimeoutMillis: 30_000,
    application_name: "agenttrust-tenant-onboarding",
  });

  async function withTransaction<T>(
    work: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    let client: PoolClient;
    try {
      client = await pool.connect();
    } catch {
      throw new TenantPostgresUnavailable();
    }
    try {
      await client.query("BEGIN");
      const result = await work(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await rollback(client);
      if (
        error instanceof TenantPostgresConflict ||
        error instanceof TenantPostgresDenied
      ) {
        throw error;
      }
      throw new TenantPostgresUnavailable();
    } finally {
      client.release();
    }
  }

  async function setIdentity(
    client: PoolClient,
    principal: VerifiedPrincipal,
  ): Promise<void> {
    await client.query(
      "SELECT set_config('agenttrust.external_issuer', $1, true)",
      [principal.issuer],
    );
    await client.query(
      "SELECT set_config('agenttrust.external_subject', $1, true)",
      [principal.subject],
    );
    await client.query(
      "SELECT set_config('agenttrust.identity_id', $1, true)",
      [principal.identityId],
    );
  }

  async function setTenant(
    client: PoolClient,
    tenantId: string,
  ): Promise<void> {
    await client.query("SELECT set_config('agenttrust.tenant_id', $1, true)", [
      tenantId,
    ]);
  }

  async function setMembershipRole(
    client: PoolClient,
    role: string,
  ): Promise<void> {
    await client.query(
      "SELECT set_config('agenttrust.membership_role', $1, true)",
      [role],
    );
  }

  async function lockActor(
    client: PoolClient,
    principal: VerifiedPrincipal,
    tenantId: string,
  ): Promise<MembershipRow> {
    await setIdentity(client, principal);
    await setTenant(client, tenantId);
    const result = await client.query<MembershipRow & { status: string }>(
      `SELECT m.tenant_id, m.identity_id, m.role, m.status, m.revision
       FROM tenant_memberships m
       JOIN external_identities i ON i.identity_id = m.identity_id
       JOIN tenants t ON t.tenant_id = m.tenant_id
       WHERE m.identity_id = $1 AND m.tenant_id = $2
         AND i.status = 'active' AND m.status = 'active' AND t.status = 'active'
       FOR SHARE OF i, m, t`,
      [principal.identityId, tenantId],
    );
    const membership = result.rows[0];
    if (membership === undefined) throw new TenantPostgresDenied();
    await setMembershipRole(client, membership.role);
    return membership;
  }

  function requirePermission(
    membership: MembershipRow,
    permission: TenantPermission,
  ): void {
    if (!isTenantRole(membership.role)) throw new TenantPostgresDenied();
    if (!roleAllows(membership.role, permission)) {
      throw new TenantPostgresDenied();
    }
  }

  return {
    async close() {
      await pool.end();
    },
    async createTenant(principal, input) {
      return withTransaction(async (client) => {
        await setIdentity(client, principal);
        const identity = await client.query<IdentityRow>(
          `SELECT identity_id, status FROM external_identities
           WHERE identity_id = $1 FOR SHARE`,
          [principal.identityId],
        );
        if (identity.rows[0]?.status !== "active") {
          throw new TenantPostgresDenied();
        }

        const tenantId = `tenant-${randomUUID()}`;
        await client.query(
          "SELECT set_config('agenttrust.tenant_onboarding', $1, true)",
          [tenantId],
        );
        await client.query(
          `INSERT INTO tenants
            (tenant_id, display_name, description, status, created_at, updated_at)
           VALUES ($1, $2, $3, 'active', clock_timestamp(), clock_timestamp())`,
          [tenantId, input.displayName, input.description ?? null],
        );
        await setTenant(client, tenantId);
        await setMembershipRole(client, "owner");

        await client.query(
          `INSERT INTO tenant_memberships
            (tenant_id, identity_id, role, status, revision, created_at, updated_at,
             created_by_identity_id)
           VALUES ($1, $2, 'owner', 'active', 1, clock_timestamp(), clock_timestamp(), $2)`,
          [tenantId, principal.identityId],
        );
        await client.query(
          `INSERT INTO tenant_lifecycle_events
            (event_id, tenant_id, actor_identity_id, target_identity_id,
             event_type, outcome, revision)
           VALUES ($1, $2, $3, $3, 'TENANT_CREATED', 'succeeded', 1)`,
          [`event-${randomUUID()}`, tenantId, principal.identityId],
        );

        return {
          tenantId,
          displayName: input.displayName,
          description: input.description ?? null,
          status: "active",
        };
      });
    },
    async getTenant(principal, tenantId) {
      return withTransaction(async (client) => {
        const membership = await lockActor(client, principal, tenantId);
        requirePermission(membership, "tenant:read");
        const result = await client.query<TenantRow>(
          `SELECT tenant_id, display_name, description, status
           FROM tenants WHERE tenant_id = $1`,
          [tenantId],
        );
        const tenant = result.rows[0];
        if (tenant?.status !== "active") throw new TenantPostgresDenied();
        return {
          tenantId: tenant.tenant_id,
          displayName: tenant.display_name,
          description: tenant.description,
          status: tenant.status,
        };
      });
    },
    async listMemberships(principal, tenantId) {
      return withTransaction(async (client) => {
        const membership = await lockActor(client, principal, tenantId);
        requirePermission(membership, "membership:read");
        const result = await client.query<MembershipRow>(
          `SELECT tenant_id, identity_id, role, status, revision
           FROM tenant_memberships
           WHERE tenant_id = $1
           ORDER BY identity_id`,
          [tenantId],
        );
        return result.rows.map((row) => {
          if (!isTenantRole(row.role)) throw new TenantPostgresUnavailable();
          return {
            tenantId: row.tenant_id,
            identityId: row.identity_id,
            role: row.role,
            status: row.status,
            revision: row.revision,
          };
        });
      });
    },
    async createMembership(principal, tenantId, input) {
      return withTransaction(async (client) => {
        const actor = await lockActor(client, principal, tenantId);
        requirePermission(actor, "membership:create");
        if (input.role === "admin" && actor.role !== "owner") {
          throw new TenantPostgresDenied();
        }
        if (input.identityId === principal.identityId) {
          throw new TenantPostgresDenied();
        }
        const targetIdentity = await client.query<IdentityRow>(
          `SELECT identity_id, status FROM external_identities
           WHERE identity_id = $1 FOR SHARE`,
          [input.identityId],
        );
        if (targetIdentity.rows[0]?.status !== "active") {
          throw new TenantPostgresConflict("UNKNOWN_IDENTITY");
        }

        const existing = await client.query<MembershipRow>(
          `SELECT tenant_id, identity_id, role, status, revision
           FROM tenant_memberships
           WHERE tenant_id = $1 AND identity_id = $2 FOR SHARE`,
          [tenantId, input.identityId],
        );
        if (existing.rows[0] !== undefined) {
          throw new TenantPostgresConflict("DUPLICATE");
        }

        await client.query(
          `INSERT INTO tenant_memberships
            (tenant_id, identity_id, role, status, revision, created_at, updated_at,
             created_by_identity_id)
           VALUES ($1, $2, $3, 'active', 1, clock_timestamp(), clock_timestamp(), $4)`,
          [tenantId, input.identityId, input.role, principal.identityId],
        );
        await client.query(
          `INSERT INTO tenant_lifecycle_events
            (event_id, tenant_id, actor_identity_id, target_identity_id,
             event_type, outcome, revision)
           VALUES ($1, $2, $3, $4, 'MEMBERSHIP_CREATED', 'succeeded', 1)`,
          [
            `event-${randomUUID()}`,
            tenantId,
            principal.identityId,
            input.identityId,
          ],
        );
        return {
          tenantId,
          identityId: input.identityId,
          role: input.role,
          status: "active",
          revision: 1,
        };
      });
    },
    async updateMembership(principal, tenantId, identityId, input) {
      return withTransaction(async (client) => {
        const actor = await lockActor(client, principal, tenantId);
        const permission =
          input.operation === "change_role"
            ? "membership:update"
            : input.operation === "suspend"
              ? "membership:suspend"
              : input.operation === "reactivate"
                ? "membership:update"
                : "membership:revoke";
        requirePermission(actor, permission);
        if (identityId === principal.identityId) {
          throw new TenantPostgresDenied();
        }

        const target = await client.query<MembershipRow>(
          `SELECT tenant_id, identity_id, role, status, revision
           FROM tenant_memberships
           WHERE tenant_id = $1 AND identity_id = $2 FOR SHARE`,
          [tenantId, identityId],
        );
        const membership = target.rows[0];
        if (membership === undefined)
          throw new TenantPostgresConflict("UNKNOWN_IDENTITY");
        if (membership.revision !== input.revision) {
          throw new TenantPostgresConflict("STALE_REVISION");
        }
        if (membership.role === "owner") {
          throw new TenantPostgresDenied();
        }
        if (membership.role === "admin" && actor.role !== "owner") {
          throw new TenantPostgresDenied();
        }

        let nextStatus = membership.status;
        let nextRole = membership.role;
        let eventType:
          | "MEMBERSHIP_ROLE_CHANGED"
          | "MEMBERSHIP_SUSPENDED"
          | "MEMBERSHIP_REACTIVATED"
          | "MEMBERSHIP_REVOKED";

        if (input.operation === "change_role") {
          if (membership.status !== "active")
            throw new TenantPostgresConflict("INVALID_TRANSITION");
          if (input.role === "admin" && actor.role !== "owner")
            throw new TenantPostgresDenied();
          nextRole = input.role;
          eventType = "MEMBERSHIP_ROLE_CHANGED";
        } else if (input.operation === "suspend") {
          if (membership.status !== "active")
            throw new TenantPostgresConflict("INVALID_TRANSITION");
          nextStatus = "suspended";
          eventType = "MEMBERSHIP_SUSPENDED";
        } else if (input.operation === "reactivate") {
          if (membership.status !== "suspended")
            throw new TenantPostgresConflict("INVALID_TRANSITION");
          nextStatus = "active";
          eventType = "MEMBERSHIP_REACTIVATED";
        } else {
          if (membership.status === "revoked")
            throw new TenantPostgresConflict("INVALID_TRANSITION");
          nextStatus = "revoked";
          eventType = "MEMBERSHIP_REVOKED";
        }

        if (!isTenantRole(nextRole)) throw new TenantPostgresUnavailable();
        const nextRevision = membership.revision + 1;
        await client.query(
          `UPDATE tenant_memberships
           SET role = $1, status = $2, revision = $3, updated_at = clock_timestamp()
           WHERE tenant_id = $4 AND identity_id = $5 AND revision = $6`,
          [
            nextRole,
            nextStatus,
            nextRevision,
            tenantId,
            identityId,
            input.revision,
          ],
        );
        await client.query(
          `INSERT INTO tenant_lifecycle_events
            (event_id, tenant_id, actor_identity_id, target_identity_id,
             event_type, outcome, revision)
           VALUES ($1, $2, $3, $4, $5, 'succeeded', $6)`,
          [
            `event-${randomUUID()}`,
            tenantId,
            principal.identityId,
            identityId,
            eventType,
            nextRevision,
          ],
        );
        return {
          tenantId,
          identityId,
          role: nextRole,
          status: nextStatus,
          revision: nextRevision,
        };
      });
    },
  };
}

async function rollback(client: PoolClient): Promise<void> {
  try {
    await client.query("ROLLBACK");
  } catch {
    // The failed connection is discarded when released.
  }
}
