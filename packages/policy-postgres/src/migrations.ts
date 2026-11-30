import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import type { Pool, PoolClient } from "pg";

const migrationDirectory = fileURLToPath(
  new URL("../migrations/", import.meta.url),
);
const migrationLockId = "470349056117";

type Migration = { name: string; checksum: string; sql: string };

async function loadMigrations(): Promise<Migration[]> {
  const names = (await readdir(migrationDirectory))
    .filter((name) => /^\d{4}_[a-z0-9_]+\.sql$/.test(name))
    .sort();
  const migrations: Migration[] = [];
  for (const name of names) {
    const sql = await readFile(
      new URL(`../migrations/${name}`, import.meta.url),
      "utf8",
    );
    migrations.push({
      name,
      checksum: createHash("sha256").update(sql).digest("hex"),
      sql,
    });
  }
  return migrations;
}

export async function migratePolicyDatabase(pool: Pool): Promise<void> {
  const migrations = await loadMigrations();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [
      migrationLockId,
    ]);
    await client.query(`
      CREATE TABLE IF NOT EXISTS agenttrust_schema_migrations (
        migration_name text PRIMARY KEY,
        checksum text NOT NULL,
        applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
      )
    `);

    const appliedResult = await client.query<{
      migration_name: string;
      checksum: string;
    }>("SELECT migration_name, checksum FROM agenttrust_schema_migrations");
    const applied = new Map(
      appliedResult.rows.map((row) => [row.migration_name, row.checksum]),
    );

    for (const migration of migrations) {
      const previousChecksum = applied.get(migration.name);
      if (previousChecksum !== undefined) {
        if (previousChecksum !== migration.checksum) {
          throw new Error(
            `Applied migration checksum mismatch: ${migration.name}`,
          );
        }
        continue;
      }

      await client.query(migration.sql);
      await client.query(
        `INSERT INTO agenttrust_schema_migrations (migration_name, checksum)
         VALUES ($1, $2)`,
        [migration.name, migration.checksum],
      );
    }

    await client.query("COMMIT");
  } catch (error) {
    await rollbackQuietly(client);
    throw error;
  } finally {
    client.release();
  }
}

async function rollbackQuietly(client: PoolClient): Promise<void> {
  try {
    await client.query("ROLLBACK");
  } catch {
    // Preserve the migration error; the connection is released below.
  }
}
