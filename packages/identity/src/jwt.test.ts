import { createServer, type Server } from "node:http";
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";
import { afterEach, describe, expect, it } from "vitest";
import type { AuthenticationConfig } from "./config.js";
import { AuthenticationRejected, AuthenticationUnavailable } from "./errors.js";
import { createJwtAccessTokenVerifier } from "./jwt.js";

type TestKey = {
  privateKey: Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];
  jwk: JWK;
};

async function makeKey(kid: string, alg: "RS256" | "ES256"): Promise<TestKey> {
  const pair = await generateKeyPair(alg);
  const jwk = await exportJWK(pair.publicKey);
  jwk.kid = kid;
  jwk.alg = alg;
  jwk.use = "sig";
  return { privateKey: pair.privateKey, jwk };
}

async function startJwksServer(keys: JWK[]): Promise<{
  server: Server;
  url: URL;
  setKeys: (next: JWK[]) => void;
  setStatus: (status: number) => void;
}> {
  let activeKeys = keys;
  let status = 200;
  const server = createServer((_request, response) => {
    response.writeHead(status, { "content-type": "application/json" });
    response.end(JSON.stringify({ keys: activeKeys }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("Could not start JWKS test server.");
  }
  return {
    server,
    url: new URL(`http://127.0.0.1:${address.port}/jwks`),
    setKeys(next) {
      activeKeys = next;
    },
    setStatus(next) {
      status = next;
    },
  };
}

async function token(
  key: TestKey,
  input: {
    issuer?: string;
    audience?: string;
    subject?: string;
    includeAccessTokenType?: boolean;
    expiration?: number;
    includeExpiration?: boolean;
    includeIssuedAt?: boolean;
    notBefore?: number;
  } = {},
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const protectedHeader = {
    alg: key.jwk.alg as "RS256" | "ES256",
    kid: key.jwk.kid!,
    ...(input.includeAccessTokenType === false ? {} : { typ: "at+jwt" }),
  };
  const jwt = new SignJWT({})
    .setProtectedHeader(protectedHeader)
    .setIssuer(input.issuer ?? "https://issuer.example.test/")
    .setAudience(input.audience ?? "agenttrust-api")
    .setSubject(input.subject ?? "subject-1");
  if (input.includeIssuedAt !== false) jwt.setIssuedAt(now);
  if (input.includeExpiration !== false) {
    jwt.setExpirationTime(input.expiration ?? now + 600);
  }
  if (input.notBefore !== undefined) jwt.setNotBefore(input.notBefore);
  return jwt.sign(key.privateKey);
}

const servers: Server[] = [];

afterEach(async () => {
  await Promise.all(
    servers
      .splice(0)
      .map(
        (server) =>
          new Promise<void>((resolve, reject) =>
            server.close((error) => (error ? reject(error) : resolve())),
          ),
      ),
  );
});

describe("OIDC API access token verification", () => {
  it("verifies signature, issuer, audience, subject, issued-at, and expiry", async () => {
    const key = await makeKey("rotation-1", "RS256");
    const jwks = await startJwksServer([key.jwk]);
    servers.push(jwks.server);
    const config: AuthenticationConfig = {
      issuer: "https://issuer.example.test/",
      audience: "agenttrust-api",
      jwksUrl: jwks.url,
      clockToleranceSeconds: 0,
      maxTokenAgeSeconds: 3600,
    };
    const verified = await createJwtAccessTokenVerifier(config).verify(
      await token(key),
    );
    expect(verified.issuer).toBe(config.issuer);
    expect(verified.subject).toBe("subject-1");
    expect(verified.expiresAt).toBeGreaterThan(verified.issuedAt);
  });

  it("rejects incorrect issuer, audience, missing subject/expiry, and future nbf", async () => {
    const key = await makeKey("claim-checks", "RS256");
    const jwks = await startJwksServer([key.jwk]);
    servers.push(jwks.server);
    const verifier = createJwtAccessTokenVerifier({
      issuer: "https://issuer.example.test/",
      audience: "agenttrust-api",
      jwksUrl: jwks.url,
      clockToleranceSeconds: 0,
      maxTokenAgeSeconds: 3600,
    });
    const invalid = [
      await token(key, { issuer: "https://attacker.example.test/" }),
      await token(key, { audience: "another-api" }),
      await token(key, { subject: "" }),
      await token(key, { includeExpiration: false }),
      await token(key, { includeIssuedAt: false }),
      await token(key, { includeAccessTokenType: false }),
      await token(key, { expiration: Math.floor(Date.now() / 1000) - 60 }),
      await token(key, { notBefore: Math.floor(Date.now() / 1000) + 60 }),
      "not.a.jwt",
      "a".repeat(16_385),
    ];
    for (const jwt of invalid) {
      await expect(verifier.verify(jwt)).rejects.toBeInstanceOf(
        AuthenticationRejected,
      );
    }
  });

  it("rejects invalid signatures and unsupported algorithms", async () => {
    const trusted = await makeKey("sig-check", "RS256");
    const attacker = await makeKey("sig-check", "RS256");
    const jwks = await startJwksServer([trusted.jwk]);
    servers.push(jwks.server);
    const verifier = createJwtAccessTokenVerifier({
      issuer: "https://issuer.example.test/",
      audience: "agenttrust-api",
      jwksUrl: jwks.url,
      clockToleranceSeconds: 0,
      maxTokenAgeSeconds: 3600,
    });
    await expect(verifier.verify(await token(attacker))).rejects.toBeInstanceOf(
      AuthenticationRejected,
    );
    const hmacToken = await new SignJWT({})
      .setProtectedHeader({ alg: "HS256", kid: "sig-check" })
      .setIssuer("https://issuer.example.test/")
      .setAudience("agenttrust-api")
      .setSubject("subject-1")
      .setIssuedAt()
      .setExpirationTime("10m")
      .sign(new TextEncoder().encode("not-a-trusted-key"));
    await expect(verifier.verify(hmacToken)).rejects.toBeInstanceOf(
      AuthenticationRejected,
    );
  });

  it("refreshes the JWKS for key rotation and fails closed on endpoint errors", async () => {
    const first = await makeKey("rotation-old", "ES256");
    const second = await makeKey("rotation-new", "ES256");
    const jwks = await startJwksServer([first.jwk]);
    servers.push(jwks.server);
    const verifier = createJwtAccessTokenVerifier({
      issuer: "https://issuer.example.test/",
      audience: "agenttrust-api",
      jwksUrl: jwks.url,
      clockToleranceSeconds: 0,
      maxTokenAgeSeconds: 3600,
    });
    await verifier.verify(await token(first));
    jwks.setKeys([first.jwk, second.jwk]);
    const rotatedVerifier = createJwtAccessTokenVerifier({
      issuer: "https://issuer.example.test/",
      audience: "agenttrust-api",
      jwksUrl: jwks.url,
      clockToleranceSeconds: 0,
      maxTokenAgeSeconds: 3600,
    });
    await rotatedVerifier.verify(await token(second));
    jwks.setStatus(503);
    const third = await makeKey("rotation-third", "ES256");
    const unavailableToken = await token(third);
    const offlineVerifier = createJwtAccessTokenVerifier({
      issuer: "https://issuer.example.test/",
      audience: "agenttrust-api",
      jwksUrl: jwks.url,
      clockToleranceSeconds: 0,
      maxTokenAgeSeconds: 3600,
    });
    await expect(
      offlineVerifier.verify(unavailableToken),
    ).rejects.toBeInstanceOf(AuthenticationUnavailable);
  });
});
