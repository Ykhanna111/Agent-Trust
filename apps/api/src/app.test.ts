import { afterEach, describe, expect, it } from "vitest";
import {
  AuthenticationRejected,
  AuthenticationUnavailable,
  createIdentityAuthenticator,
  type ActiveTenantMembership,
} from "@agenttrust/identity";
import { buildApp } from "./app.js";

describe("API application", () => {
  const apps: ReturnType<typeof buildApp>[] = [];

  afterEach(async () => {
    await Promise.all(apps.splice(0).map((app) => app.close()));
  });

  it("reports only that the API process is healthy", async () => {
    const app = buildApp({ logger: false });
    apps.push(app);

    const response = await app.inject({ method: "GET", url: "/health" });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: "ok" });
  });

  it("returns a safe not-found error response", async () => {
    const app = buildApp({ logger: false });
    apps.push(app);

    const response = await app.inject({ method: "GET", url: "/missing" });

    expect(response.statusCode).toBe(404);
    expect(response.json()).toEqual({
      error: {
        code: "NOT_FOUND",
        message: "Route not found.",
      },
    });
  });

  it("keeps /v1/me unavailable rather than anonymous when auth is not configured", async () => {
    const app = buildApp({ logger: false });
    apps.push(app);

    const response = await app.inject({ method: "GET", url: "/v1/me" });
    expect(response.statusCode).toBe(503);
    expect(response.json()).toEqual({
      error: {
        code: "AUTHENTICATION_UNAVAILABLE",
        message: "Authentication is unavailable.",
      },
    });
  });

  it("keeps tenant onboarding unavailable and unauthenticated requests fail closed", async () => {
    const app = buildApp({ logger: false });
    apps.push(app);

    const unavailable = await app.inject({
      method: "POST",
      url: "/v1/tenants",
      payload: { displayName: "Example Org" },
    });
    expect(unavailable.statusCode).toBe(503);
    expect(unavailable.json().error.code).toBe("AUTHENTICATION_UNAVAILABLE");

    const authenticatedWithoutTenantService = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            return {
              identityId: "identity-42",
              issuer: "https://issuer.example.test/",
              subject: "subject-42",
              issuedAt: 1_800_000_000,
              expiresAt: 1_800_000_600,
              authenticationMethod: "oidc-bearer-jwt",
              memberships: [],
            };
          },
        },
      },
    );
    apps.push(authenticatedWithoutTenantService);
    const denied = await authenticatedWithoutTenantService.inject({
      method: "POST",
      url: "/v1/tenants",
      payload: { displayName: "Example Org" },
    });
    expect(denied.statusCode).toBe(503);
  });

  it("validates tenant creation and rejects caller-supplied authority fields", async () => {
    const app = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            return {
              identityId: "identity-42",
              issuer: "https://issuer.example.test/",
              subject: "subject-42",
              issuedAt: 1_800_000_000,
              expiresAt: 1_800_000_600,
              authenticationMethod: "oidc-bearer-jwt",
              memberships: [],
            };
          },
        },
        tenantRepository: {
          async createTenant() {
            throw new Error("not implemented");
          },
          async getTenant() {
            throw new Error("not implemented");
          },
          async listMemberships() {
            throw new Error("not implemented");
          },
          async createMembership() {
            throw new Error("not implemented");
          },
          async updateMembership() {
            throw new Error("not implemented");
          },
        },
      },
    );
    apps.push(app);

    const invalid = await app.inject({
      method: "POST",
      url: "/v1/tenants",
      headers: { authorization: "Bearer test.jwt.token" },
      payload: {
        displayName: " ",
        tenantId: "caller-value",
        ownerRole: "owner",
      },
    });
    expect(invalid.statusCode).toBe(400);
    expect(invalid.json().error.code).toBe("INVALID_REQUEST");
  });

  it("protects /v1/me and returns only the verified internal identity and memberships", async () => {
    const token = "test.jwt.token";
    const memberships: ActiveTenantMembership[] = [
      {
        tenantId: "tenant-1",
        role: "developer",
        status: "active",
      },
    ];
    const authenticator = createIdentityAuthenticator({
      verifier: {
        async verify(value) {
          expect(value).toBe(token);
          return {
            issuer: "https://issuer.example.test/",
            subject: "subject-42",
            issuedAt: 1_800_000_000,
            expiresAt: 1_800_000_600,
          };
        },
      },
      repository: {
        async resolveVerifiedExternalIdentity() {
          return {
            identityId: "identity-42",
            issuer: "https://issuer.example.test/",
            subject: "subject-42",
            issuedAt: 1_800_000_000,
            expiresAt: 1_800_000_600,
            authenticationMethod: "oidc-bearer-jwt",
            memberships,
          };
        },
      },
    });
    const app = buildApp(
      { logger: false },
      { identityAuthenticator: authenticator },
    );
    apps.push(app);

    const missing = await app.inject({ method: "GET", url: "/v1/me" });
    expect(missing.statusCode).toBe(401);
    expect(missing.body).not.toContain(token);

    const response = await app.inject({
      method: "GET",
      url: "/v1/me",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      identity: {
        id: "identity-42",
        issuer: "https://issuer.example.test/",
        subject: "subject-42",
        status: "active",
      },
      memberships: [
        { tenantId: "tenant-1", role: "developer", status: "active" },
      ],
    });
    expect(response.body).not.toContain(token);
    expect(response.body).not.toContain("issuedAt");

    memberships.push({
      tenantId: "tenant-2",
      role: "auditor",
      status: "active",
    });
    const multiple = await app.inject({
      method: "GET",
      url: "/v1/me",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(multiple.json().memberships).toHaveLength(2);
  });

  it("uses generic errors for invalid tokens and unavailable identity services", async () => {
    const rejected = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            throw new AuthenticationRejected();
          },
        },
      },
    );
    const unavailable = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            throw new AuthenticationUnavailable();
          },
        },
      },
    );
    apps.push(rejected, unavailable);
    const invalid = await rejected.inject({
      method: "GET",
      url: "/v1/me",
      headers: { authorization: "Bearer token-secret-value" },
    });
    expect(invalid.statusCode).toBe(401);
    expect(invalid.body).not.toContain("token-secret-value");

    const offline = await unavailable.inject({
      method: "GET",
      url: "/v1/me",
      headers: { authorization: "Bearer valid-looking-token" },
    });
    expect(offline.statusCode).toBe(503);
    expect(offline.body).not.toContain("valid-looking-token");
  });
});
