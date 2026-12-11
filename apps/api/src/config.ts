import { z } from "zod";
import {
  parseAuthenticationConfig,
  type AuthenticationConfig,
} from "@agenttrust/identity";
import {
  createHmacKeyRing,
  HmacKeyRingConfigError,
  type HmacKeyRing,
} from "./hmac-key-ring.js";

const EnvironmentSchema = z.object({
  API_HOST: z.string().min(1).default("127.0.0.1"),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  IDEMPOTENCY_RESERVATION_WAIT_MS: z
    .string()
    .regex(/^[1-9][0-9]*$/)
    .transform(Number)
    .pipe(z.number().int().min(1).max(2_147_483_647))
    .optional(),
});

export type AppConfig = {
  host: string;
  port: number;
  authentication?: AuthenticationConfig;
  hmacKeyRing?: HmacKeyRing;
  idempotencyReservationWaitMilliseconds?: number;
};

export class ConfigurationError extends Error {
  constructor() {
    super(
      "Invalid API configuration. Check API_HOST, API_PORT, and NODE_ENV; also check IDEMPOTENCY_RESERVATION_WAIT_MS and HMAC_CURRENT_KEY_ID/HMAC_KEYS_JSON when configured.",
    );
    this.name = "ConfigurationError";
  }
}

export function loadConfig(
  environment: NodeJS.ProcessEnv = process.env,
): AppConfig {
  const parsed = EnvironmentSchema.safeParse(environment);

  if (!parsed.success) {
    throw new ConfigurationError();
  }

  const authentication = parseAuthenticationConfig(environment);
  let hmacKeyRing: HmacKeyRing | undefined;
  const currentKeyId = environment.HMAC_CURRENT_KEY_ID;
  const keysJson = environment.HMAC_KEYS_JSON;
  if (currentKeyId !== undefined || keysJson !== undefined) {
    if (currentKeyId === undefined || keysJson === undefined) {
      throw new ConfigurationError();
    }
    let keys: unknown;
    try {
      keys = JSON.parse(keysJson);
    } catch {
      throw new ConfigurationError();
    }
    try {
      hmacKeyRing = createHmacKeyRing({
        currentKeyId,
        keys,
      });
    } catch (error) {
      if (error instanceof HmacKeyRingConfigError) {
        throw new ConfigurationError();
      }
      throw error;
    }
  }
  return {
    host: parsed.data.API_HOST,
    port: parsed.data.API_PORT,
    ...(authentication === undefined ? {} : { authentication }),
    ...(hmacKeyRing === undefined ? {} : { hmacKeyRing }),
    ...(parsed.data.IDEMPOTENCY_RESERVATION_WAIT_MS === undefined
      ? {}
      : {
          idempotencyReservationWaitMilliseconds:
            parsed.data.IDEMPOTENCY_RESERVATION_WAIT_MS,
        }),
  };
}
