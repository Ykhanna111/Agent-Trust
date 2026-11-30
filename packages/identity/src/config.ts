import { z } from "zod";

const OptionalAuthEnvironment = z.object({
  AUTH_ISSUER: z.string().optional(),
  AUTH_AUDIENCE: z.string().optional(),
  AUTH_JWKS_URL: z.string().optional(),
  AUTH_CLOCK_TOLERANCE_SECONDS: z.coerce
    .number()
    .int()
    .min(0)
    .max(60)
    .default(5),
  AUTH_MAX_TOKEN_AGE_SECONDS: z.coerce
    .number()
    .int()
    .min(60)
    .max(86_400)
    .default(3600),
  AUTH_ALLOW_HTTP_LOCAL_JWKS: z.enum(["0", "1"]).default("0"),
  NODE_ENV: z.string().optional(),
});

export type AuthenticationConfig = {
  issuer: string;
  audience: string;
  jwksUrl: URL;
  clockToleranceSeconds: number;
  maxTokenAgeSeconds: number;
};

export class AuthenticationConfigurationError extends Error {
  constructor() {
    super("Invalid authentication configuration.");
    this.name = "AuthenticationConfigurationError";
  }
}

function validIssuer(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      url.protocol === "https:" &&
      url.username.length === 0 &&
      url.password.length === 0 &&
      url.search.length === 0 &&
      url.hash.length === 0
    );
  } catch {
    return false;
  }
}

function validJwksUrl(
  value: string,
  allowLocalHttp: boolean,
  nodeEnv: string | undefined,
): URL | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (
    url.username.length > 0 ||
    url.password.length > 0 ||
    url.hash.length > 0
  ) {
    return undefined;
  }
  if (url.protocol === "https:") return url;
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (
    url.protocol === "http:" &&
    loopback &&
    nodeEnv === "test" &&
    allowLocalHttp
  ) {
    return url;
  }
  return undefined;
}

export function parseAuthenticationConfig(
  environment: NodeJS.ProcessEnv = process.env,
): AuthenticationConfig | undefined {
  const parsed = OptionalAuthEnvironment.safeParse(environment);
  if (!parsed.success) throw new AuthenticationConfigurationError();
  const { data } = parsed;
  const values = [data.AUTH_ISSUER, data.AUTH_AUDIENCE, data.AUTH_JWKS_URL];
  if (values.every((value) => value === undefined || value.length === 0)) {
    return undefined;
  }
  if (
    values.some((value) => value === undefined || value.length === 0) ||
    !validIssuer(data.AUTH_ISSUER!)
  ) {
    throw new AuthenticationConfigurationError();
  }
  const jwksUrl = validJwksUrl(
    data.AUTH_JWKS_URL!,
    data.AUTH_ALLOW_HTTP_LOCAL_JWKS === "1",
    data.NODE_ENV,
  );
  if (
    jwksUrl === undefined ||
    data.AUTH_AUDIENCE!.length > 512 ||
    data.AUTH_AUDIENCE!.trim() !== data.AUTH_AUDIENCE ||
    data.AUTH_ISSUER!.length > 2048
  ) {
    throw new AuthenticationConfigurationError();
  }
  return {
    issuer: data.AUTH_ISSUER!,
    audience: data.AUTH_AUDIENCE!,
    jwksUrl,
    clockToleranceSeconds: data.AUTH_CLOCK_TOLERANCE_SECONDS,
    maxTokenAgeSeconds: data.AUTH_MAX_TOKEN_AGE_SECONDS,
  };
}
