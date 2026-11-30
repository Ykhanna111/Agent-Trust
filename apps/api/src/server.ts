import { config as loadDotEnv } from "dotenv";
import { fileURLToPath } from "node:url";
import { buildApp } from "./app.js";
import { loadConfig } from "./config.js";
import {
  createIdentityAuthenticator,
  createJwtAccessTokenVerifier,
} from "@agenttrust/identity";
import {
  createPolicyPostgresIdentityRepository,
  createTenantPostgresRepository,
} from "@agenttrust/policy-postgres";

loadDotEnv({ path: fileURLToPath(new URL("../../../.env", import.meta.url)) });

const config = loadConfig();
const identityRepository =
  config.authentication !== undefined && process.env.DATABASE_URL !== undefined
    ? createPolicyPostgresIdentityRepository()
    : undefined;
const identityAuthenticator =
  config.authentication === undefined
    ? undefined
    : createIdentityAuthenticator({
        verifier: createJwtAccessTokenVerifier(config.authentication),
        ...(identityRepository === undefined
          ? {}
          : { repository: identityRepository }),
      });
const tenantRepository =
  config.authentication !== undefined && process.env.DATABASE_URL !== undefined
    ? createTenantPostgresRepository()
    : undefined;
const closeDependencies = async () => {
  await Promise.all([
    ...(identityRepository === undefined ? [] : [identityRepository.close()]),
    ...(tenantRepository === undefined ? [] : [tenantRepository.close()]),
  ]);
};
const app = buildApp(
  {},
  {
    ...(identityAuthenticator === undefined ? {} : { identityAuthenticator }),
    ...(tenantRepository === undefined ? {} : { tenantRepository }),
    closeDependencies,
  },
);

try {
  await app.listen({ host: config.host, port: config.port });
} catch {
  app.log.error("API server failed to start.");
  process.exitCode = 1;
}

let isShuttingDown = false;

async function shutdown(signal: NodeJS.Signals): Promise<void> {
  if (isShuttingDown) {
    return;
  }

  isShuttingDown = true;
  app.log.info({ signal }, "Closing API server.");

  try {
    await app.close();
  } catch {
    app.log.error("API server failed to close cleanly.");
    process.exitCode = 1;
  }
}

process.once("SIGINT", () => void shutdown("SIGINT"));
process.once("SIGTERM", () => void shutdown("SIGTERM"));
