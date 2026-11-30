import { AuthenticationRejected, AuthenticationUnavailable } from "./errors.js";
import type {
  AccessTokenVerifier,
  IdentityAuthenticator,
  IdentityRepository,
  VerifiedPrincipal,
} from "./model.js";

const MAX_AUTHORIZATION_LENGTH = 16_400;

export function createIdentityAuthenticator(input: {
  verifier: AccessTokenVerifier;
  repository?: IdentityRepository;
}): IdentityAuthenticator {
  return {
    async authenticateAuthorizationHeader(header) {
      if (header === undefined || header.length > MAX_AUTHORIZATION_LENGTH) {
        throw new AuthenticationRejected();
      }
      const match = /^Bearer ([A-Za-z0-9._~-]+)$/i.exec(header);
      if (match === null) throw new AuthenticationRejected();
      let verified;
      try {
        verified = await input.verifier.verify(match[1]!);
      } catch (error) {
        if (
          error instanceof AuthenticationRejected ||
          error instanceof AuthenticationUnavailable
        ) {
          throw error;
        }
        throw new AuthenticationUnavailable();
      }
      if (input.repository === undefined) {
        throw new AuthenticationUnavailable();
      }
      let principal: VerifiedPrincipal;
      try {
        principal =
          await input.repository.resolveVerifiedExternalIdentity(verified);
      } catch (error) {
        if (error instanceof AuthenticationRejected) throw error;
        throw new AuthenticationUnavailable();
      }
      return principal;
    },
  };
}
