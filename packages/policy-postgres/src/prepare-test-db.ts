import { Pool } from "pg";
import { parsePolicyPostgresConfig } from "./config.js";
import { migratePolicyDatabase } from "./migrations.js";

const migrationUrl = process.env.MIGRATION_DATABASE_URL;
const applicationUrl = process.env.DATABASE_URL;
if (!migrationUrl || !applicationUrl) {
  throw new Error(
    "MIGRATION_DATABASE_URL and DATABASE_URL are required to prepare the integration database.",
  );
}

const adminConfig = parsePolicyPostgresConfig({
  ...process.env,
  DATABASE_URL: migrationUrl,
});
const applicationConfig = parsePolicyPostgresConfig(process.env);
const adminPool = new Pool({
  connectionString: adminConfig.connectionString,
  max: 1,
  connectionTimeoutMillis: 5_000,
  application_name: "agenttrust-policy-test-setup",
});
const roleName = new URL(applicationConfig.connectionString).username;
const rolePassword = new URL(applicationConfig.connectionString).password;

function postgresErrorCode(error: unknown): string | undefined {
  if (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string"
  ) {
    return error.code;
  }
  return undefined;
}

try {
  if (!roleName || !rolePassword || roleName === "postgres") {
    throw new Error("DATABASE_URL must use a dedicated non-owner test role.");
  }
  const createRole = await adminPool.query<{ statement: string }>(
    "SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', $1::text, $2::text) AS statement",
    [roleName, rolePassword],
  );
  try {
    await adminPool.query(createRole.rows[0]!.statement);
  } catch (error) {
    if (postgresErrorCode(error) !== "42710") {
      throw error;
    }
    const alterRole = await adminPool.query<{ statement: string }>(
      "SELECT format('ALTER ROLE %I LOGIN PASSWORD %L', $1::text, $2::text) AS statement",
      [roleName, rolePassword],
    );
    await adminPool.query(alterRole.rows[0]!.statement);
  }
  const secureRole = await adminPool.query<{ statement: string }>(
    `SELECT format('ALTER ROLE %I NOSUPERUSER NOBYPASSRLS', $1::text) AS statement`,
    [roleName],
  );
  await adminPool.query(secureRole.rows[0]!.statement);

  await migratePolicyDatabase(adminPool);
  const database = await adminPool.query<{ name: string }>(
    "SELECT current_database() AS name",
  );
  const grants = await adminPool.query<{ statement: string }>(
    `SELECT format('GRANT CONNECT ON DATABASE %I TO %I', $1::text, $2::text) AS statement`,
    [database.rows[0]!.name, roleName],
  );
  await adminPool.query(grants.rows[0]!.statement);
  await adminPool.query(
    `GRANT USAGE ON SCHEMA public TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT SELECT ON policies, policy_versions, policy_lifecycle_events TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT INSERT, UPDATE ON policies, policy_versions TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT INSERT ON policy_lifecycle_events TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT SELECT, INSERT ON external_identities TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT SELECT ON tenants, tenant_memberships TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT INSERT, UPDATE ON tenants TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT INSERT, UPDATE ON tenant_memberships TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT SELECT, INSERT ON tenant_lifecycle_events TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT UPDATE (lock_marker) ON external_identities, tenants, tenant_memberships TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT SELECT ON policy_create_idempotency TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT INSERT (tenant_id, identity_id, operation, operation_version, key_fingerprint, request_digest, hmac_key_id, state) ON policy_create_idempotency TO "${roleName.replaceAll('"', '""')}"`,
  );
  await adminPool.query(
    `GRANT UPDATE (state, policy_id, policy_version, completed_at) ON policy_create_idempotency TO "${roleName.replaceAll('"', '""')}"`,
  );
  console.info("Disposable policy PostgreSQL integration database is ready.");
} catch (error) {
  const code =
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string"
      ? ` (database error code ${error.code})`
      : "";
  console.error(
    `Could not prepare the policy PostgreSQL integration database${code}.`,
  );
  process.exitCode = 1;
} finally {
  await adminPool.end();
}
