import { randomUUID } from "node:crypto";
import {
  AuthenticationRejected,
  AuthenticationUnavailable,
} from "@agenttrust/identity";
import type {
  ActiveTenantMembership,
  ExternalIdentity,
  IdentityRepository,
  VerifiedPrincipal,
} from "@agenttrust/identity";
import { Pool, type PoolClient } from "pg";
import { isTenantRole } from "@agenttrust/identity";
import {
  parsePolicyPostgresConfig,
  type PolicyPostgresConfig,
} from "./config.js";

type IdentityRow = {
  identity_id: string;
  status: string;
};

type MembershipRow = {
  tenant_id: string;
  role: string;
};

async function rollback(client: PoolClient): Promise<void> {
  try {
    await client.query("ROLLBACK");
  } catch {
    // The failed connection is discarded when released.
  }
}

export interface PolicyPostgresIdentityRepository extends IdentityRepository {
  close(): Promise<void>;
}

export function createPolicyPostgresIdentityRepository(
  input: PolicyPostgresConfig | NodeJS.ProcessEnv = parsePolicyPostgresConfig(),
): PolicyPostgresIdentityRepository {
  const parsed =
    "connectionString" in input ? input : parsePolicyPostgresConfig(input);
  const config = parsePolicyPostgresConfig({
    DATABASE_URL: parsed.connectionString,
    POLICY_POSTGRES_POOL_SIZE: String(parsed.maxConnections),
  });
  const pool = new Pool({
    connectionString: config.connectionString,
    max: config.maxConnections,
    connectionTimeoutMillis: 5_000,
    idleTimeoutMillis: 30_000,
    application_name: "agenttrust-identity-resolution",
  });

  return {
    async close() {
      await pool.end();
    },
    async resolveVerifiedExternalIdentity(
      external: ExternalIdentity,
    ): Promise<VerifiedPrincipal> {
      let client: PoolClient;
      try {
        client = await pool.connect();
      } catch {
        throw new AuthenticationUnavailable();
      }

      try {
        await client.query("BEGIN");
        await client.query(
          "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
          [JSON.stringify([external.issuer, external.subject])],
        );
        await client.query(
          "SELECT set_config('agenttrust.external_issuer', $1, true)",
          [external.issuer],
        );
        await client.query(
          "SELECT set_config('agenttrust.external_subject', $1, true)",
          [external.subject],
        );

        let identity = await findIdentity(client, external);
        if (identity === undefined) {
          const identityId = `identity-${randomUUID()}`;
          const inserted = await client.query<IdentityRow>(
            `INSERT INTO external_identities
              (identity_id, issuer, subject, status, created_at, updated_at)
             VALUES ($1, $2, $3, 'active', clock_timestamp(), clock_timestamp())
             RETURNING identity_id, status`,
            [identityId, external.issuer, external.subject],
          );
          identity = inserted.rows[0];
        }
        if (identity === undefined || identity.status !== "active") {
          throw new AuthenticationRejected();
        }

        await client.query(
          "SELECT set_config('agenttrust.identity_id', $1, true)",
          [identity.identity_id],
        );
        const membershipRows = await client.query<MembershipRow>(
          `SELECT m.tenant_id, m.role
           FROM tenant_memberships m
           JOIN tenants t ON t.tenant_id = m.tenant_id
           WHERE m.identity_id = $1 AND m.status = 'active' AND t.status = 'active'
           ORDER BY m.tenant_id`,
          [identity.identity_id],
        );
        const memberships: ActiveTenantMembership[] = membershipRows.rows.map(
          (row) => {
            if (!isTenantRole(row.role)) {
              throw new Error("Invalid stored membership role.");
            }
            return {
              tenantId: row.tenant_id,
              role: row.role,
              status: "active",
            };
          },
        );
        await client.query("COMMIT");
        return {
          identityId: identity.identity_id,
          issuer: external.issuer,
          subject: external.subject,
          issuedAt: external.issuedAt,
          expiresAt: external.expiresAt,
          authenticationMethod: "oidc-bearer-jwt",
          memberships,
        };
      } catch (error) {
        await rollback(client);
        if (error instanceof AuthenticationRejected) throw error;
        throw new AuthenticationUnavailable();
      } finally {
        client.release();
      }
    },
  };
}

async function findIdentity(
  client: PoolClient,
  external: ExternalIdentity,
): Promise<IdentityRow | undefined> {
  const result = await client.query<IdentityRow>(
    `SELECT identity_id, status FROM external_identities
     WHERE issuer = $1 AND subject = $2 FOR SHARE`,
    [external.issuer, external.subject],
  );
  return result.rows[0];
}
