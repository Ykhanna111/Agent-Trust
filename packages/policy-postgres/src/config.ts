export type PolicyPostgresConfig = {
  connectionString: string;
  maxConnections: number;
};

export function parsePolicyPostgresConfig(
  env: NodeJS.ProcessEnv = process.env,
): PolicyPostgresConfig {
  const connectionString = env.DATABASE_URL;
  if (connectionString === undefined || connectionString.length === 0) {
    throw new Error("DATABASE_URL must be configured.");
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(connectionString);
  } catch {
    throw new Error("DATABASE_URL must be a valid PostgreSQL URL.");
  }
  if (
    !["postgres:", "postgresql:"].includes(parsedUrl.protocol) ||
    parsedUrl.hostname.length === 0 ||
    parsedUrl.pathname.length < 2
  ) {
    throw new Error("DATABASE_URL must be a valid PostgreSQL URL.");
  }

  const rawPoolSize = env.POLICY_POSTGRES_POOL_SIZE ?? "10";
  const maxConnections = Number(rawPoolSize);
  if (
    !Number.isInteger(maxConnections) ||
    maxConnections < 1 ||
    maxConnections > 50
  ) {
    throw new Error(
      "POLICY_POSTGRES_POOL_SIZE must be an integer from 1 to 50.",
    );
  }

  return { connectionString, maxConnections };
}
