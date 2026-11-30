import {
  customFetch,
  createRemoteJWKSet,
  errors as joseErrors,
  jwtVerify,
} from "jose";
import type { AuthenticationConfig } from "./config.js";
import { AuthenticationRejected, AuthenticationUnavailable } from "./errors.js";
import type { AccessTokenVerifier, ExternalIdentity } from "./model.js";

const MAX_TOKEN_LENGTH = 16_384;
const allowedAlgorithms = ["ES256", "RS256"] as const;

class JwksEndpointUnavailable extends Error {}

export function createJwtAccessTokenVerifier(
  config: AuthenticationConfig,
): AccessTokenVerifier {
  const jwks = createRemoteJWKSet(config.jwksUrl, {
    timeoutDuration: 5_000,
    cooldownDuration: 30_000,
    cacheMaxAge: 600_000,
    [customFetch]: async (input, init) => {
      try {
        const response = await fetch(input, init);
        if (response.status !== 200) throw new JwksEndpointUnavailable();
        return response;
      } catch {
        throw new JwksEndpointUnavailable();
      }
    },
  });

  return {
    async verify(token: string): Promise<ExternalIdentity> {
      if (token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
        throw new AuthenticationRejected();
      }
      try {
        const { payload, protectedHeader } = await jwtVerify(token, jwks, {
          issuer: config.issuer,
          audience: config.audience,
          algorithms: [...allowedAlgorithms],
          clockTolerance: config.clockToleranceSeconds,
          maxTokenAge: config.maxTokenAgeSeconds,
          requiredClaims: ["sub", "exp", "iat"],
        });
        if (
          protectedHeader.typ !== "at+jwt" ||
          typeof payload.sub !== "string" ||
          payload.sub.length === 0 ||
          payload.sub.length > 512 ||
          typeof payload.iat !== "number" ||
          !Number.isSafeInteger(payload.iat) ||
          typeof payload.exp !== "number" ||
          !Number.isSafeInteger(payload.exp) ||
          payload.exp <= payload.iat
        ) {
          throw new AuthenticationRejected();
        }
        return {
          issuer: config.issuer,
          subject: payload.sub,
          issuedAt: payload.iat,
          expiresAt: payload.exp,
        };
      } catch (error) {
        if (error instanceof AuthenticationRejected) throw error;
        if (
          error instanceof JwksEndpointUnavailable ||
          error instanceof joseErrors.JWKSTimeout ||
          error instanceof TypeError
        ) {
          throw new AuthenticationUnavailable();
        }
        throw new AuthenticationRejected();
      }
    },
  };
}
