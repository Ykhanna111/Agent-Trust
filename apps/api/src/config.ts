import { z } from "zod";
import {
  parseAuthenticationConfig,
  type AuthenticationConfig,
} from "@agenttrust/identity";

const EnvironmentSchema = z.object({
  API_HOST: z.string().min(1).default("127.0.0.1"),
  API_PORT: z.coerce.number().int().min(1).max(65535).default(3001),
});

export type AppConfig = {
  host: string;
  port: number;
  authentication?: AuthenticationConfig;
};

export class ConfigurationError extends Error {
  constructor() {
    super("Invalid API configuration. Check API_HOST, API_PORT, and NODE_ENV.");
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
  return {
    host: parsed.data.API_HOST,
    port: parsed.data.API_PORT,
    ...(authentication === undefined ? {} : { authentication }),
  };
}
