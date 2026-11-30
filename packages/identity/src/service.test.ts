import { describe, expect, it, vi } from "vitest";
import { AuthenticationRejected, AuthenticationUnavailable } from "./errors.js";
import { createIdentityAuthenticator } from "./service.js";

const externalIdentity = {
  issuer: "https://issuer.example.test/",
  subject: "subject-1",
  issuedAt: 1_800_000_000,
  expiresAt: 1_800_000_600,
};

function dependencies(
  verify: () => Promise<typeof externalIdentity> = async () => externalIdentity,
) {
  const resolveVerifiedExternalIdentity = vi.fn(async () => ({
    identityId: "identity-1",
    ...externalIdentity,
    authenticationMethod: "oidc-bearer-jwt" as const,
    memberships: [],
  }));
  return {
    verifier: { verify },
    repository: { resolveVerifiedExternalIdentity },
    resolveVerifiedExternalIdentity,
  };
}

describe("identity authentication", () => {
  it("rejects absent, malformed, non-bearer, and oversized authorization headers", async () => {
    const deps = dependencies();
    const auth = createIdentityAuthenticator(deps);
    for (const header of [
      undefined,
      "Basic credentials",
      "Bearer",
      "Bearer token with spaces",
      `Bearer ${"a".repeat(16_400)}`,
    ]) {
      await expect(
        auth.authenticateAuthorizationHeader(header),
      ).rejects.toBeInstanceOf(AuthenticationRejected);
    }
    expect(deps.resolveVerifiedExternalIdentity).not.toHaveBeenCalled();
  });

  it("does not resolve or create an identity before successful token verification", async () => {
    const deps = dependencies(async () => {
      throw new AuthenticationRejected();
    });
    const auth = createIdentityAuthenticator(deps);
    await expect(
      auth.authenticateAuthorizationHeader("Bearer syntactically.valid"),
    ).rejects.toBeInstanceOf(AuthenticationRejected);
    expect(deps.resolveVerifiedExternalIdentity).not.toHaveBeenCalled();
  });

  it("fails closed when persistence is not configured or unavailable", async () => {
    const withoutRepository = createIdentityAuthenticator({
      verifier: {
        async verify() {
          return externalIdentity;
        },
      },
    });
    await expect(
      withoutRepository.authenticateAuthorizationHeader("Bearer signed-token"),
    ).rejects.toBeInstanceOf(AuthenticationUnavailable);

    const unavailableRepository = dependencies();
    unavailableRepository.resolveVerifiedExternalIdentity.mockRejectedValue(
      new Error("private database detail"),
    );
    const auth = createIdentityAuthenticator(unavailableRepository);
    await expect(
      auth.authenticateAuthorizationHeader("Bearer signed-token"),
    ).rejects.toEqual(
      expect.objectContaining({
        name: "AuthenticationUnavailable",
        message: "Authentication is unavailable.",
      }),
    );
  });
});
