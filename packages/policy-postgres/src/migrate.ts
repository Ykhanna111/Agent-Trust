import { Pool } from "pg";
import { parsePolicyPostgresConfig } from "./config.js";
import { migratePolicyDatabase } from "./migrations.js";

const databaseUrl =
  process.env.MIGRATION_DATABASE_URL ?? process.env.DATABASE_URL;
if (databaseUrl === undefined || databaseUrl.length === 0) {
  throw new Error("MIGRATION_DATABASE_URL or DATABASE_URL must be configured.");
}

const config = parsePolicyPostgresConfig({
  ...process.env,
  DATABASE_URL: databaseUrl,
});
const pool = new Pool({
  connectionString: config.connectionString,
  max: 1,
  connectionTimeoutMillis: 5_000,
  idleTimeoutMillis: 5_000,
  application_name: "agenttrust-policy-migrations",
});

try {
  await migratePolicyDatabase(pool);
  console.info("Policy PostgreSQL migrations applied.");
} catch (error) {
  const code =
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string"
      ? ` (database error code ${error.code})`
      : "";
  console.error(`Policy PostgreSQL migration failed${code}.`);
  process.exitCode = 1;
} finally {
  await pool.end();
}
