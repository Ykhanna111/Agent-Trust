import { config as loadDotEnv } from "dotenv";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { buildApp } from "./app.js";
import { loadConfig } from "./config.js";
import {
  createIdentityAuthenticator,
  createJwtAccessTokenVerifier,
  MembershipPolicyAuthorization,
} from "@agenttrust/identity";
import { PolicyManagementService } from "@agenttrust/policy-management";
import {
  createPolicyPostgresIdentityRepository,
  createPolicyPostgresRepository,
  createTenantPostgresRepository,
} from "@agenttrust/policy-postgres";

loadDotEnv({ path: fileURLToPath(new URL("../../../.env", import.meta.url)) });

const config = loadConfig();
const databaseConfigured =
  typeof process.env.DATABASE_URL === "string" &&
  process.env.DATABASE_URL.length > 0;
const identityRepository =
  config.authentication !== undefined && databaseConfigured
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
  config.authentication !== undefined && databaseConfigured
    ? createTenantPostgresRepository()
    : undefined;
const policyRepository =
  config.authentication !== undefined && databaseConfigured
    ? createPolicyPostgresRepository()
    : undefined;
const policyManagementService =
  policyRepository === undefined
    ? undefined
    : new PolicyManagementService({
        repository: policyRepository,
        authorization: new MembershipPolicyAuthorization(),
        policyIds: { nextPolicyId: () => `policy-${randomUUID()}` },
        eventIds: { nextEventId: () => `event-${randomUUID()}` },
        clock: { now: () => new Date() },
      });
const closeDependencies = async () => {
  await Promise.all([
    ...(identityRepository === undefined ? [] : [identityRepository.close()]),
    ...(tenantRepository === undefined ? [] : [tenantRepository.close()]),
    ...(policyRepository === undefined ? [] : [policyRepository.close()]),
  ]);
};
const app = buildApp(
  {},
  {
    ...(identityAuthenticator === undefined ? {} : { identityAuthenticator }),
    ...(config.hmacKeyRing === undefined
      ? {}
      : { hmacKeyRing: config.hmacKeyRing }),
    ...(config.idempotencyReservationWaitMilliseconds === undefined
      ? {}
      : {
          idempotencyReservationWaitMilliseconds:
            config.idempotencyReservationWaitMilliseconds,
        }),
    ...(policyManagementService === undefined
      ? {}
      : { policyManagementService }),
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
