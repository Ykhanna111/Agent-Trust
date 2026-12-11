import { afterEach, describe, expect, it } from "vitest";
import { PassThrough } from "node:stream";
import {
  AuthenticationRejected,
  AuthenticationUnavailable,
  createIdentityAuthenticator,
  type ActiveTenantMembership,
} from "@agenttrust/identity";
import {
  PolicyManagementError,
  type PolicyEventPage,
  type PolicyLifecycleEvent,
  type PolicySummary,
  type PolicySummaryPage,
  type PolicyVersionPage,
  type PolicyVersionRecord,
} from "@agenttrust/policy-management";
import { PolicyPostgresUnavailable } from "@agenttrust/policy-postgres";
import { buildApp } from "./app.js";
import { createHmacKeyRing } from "./hmac-key-ring.js";

describe("API application", () => {
  const apps: ReturnType<typeof buildApp>[] = [];
  const principal = {
    identityId: "identity-verified",
    issuer: "https://issuer.example.test/",
    subject: "subject-verified",
    issuedAt: 1_800_000_000,
    expiresAt: 1_800_000_600,
    authenticationMethod: "oidc-bearer-jwt" as const,
    memberships: [
      {
        tenantId: "tenant-1",
        role: "viewer" as const,
        status: "active" as const,
      },
    ],
  };
  const page: PolicySummaryPage = {
    items: [
      {
        tenantId: "tenant-1",
        policyId: "policy-a",
        aggregateRevision: 3,
        latestVersionNumber: 2,
        activeVersionNumber: 2,
      },
    ],
    nextAfterPolicyId: null,
  };
  const summary: PolicySummary = page.items[0]!;
  const version: PolicyVersionRecord = {
    definition: {
      schemaVersion: "1",
      tenantId: "tenant-1",
      policyId: "policy-a",
      policyVersion: "1",
      name: "Read policy",
      rules: [
        {
          ruleId: "allow-read",
          effect: "ALLOW",
          priority: 10,
          match: {
            agentIds: ["agent-1"],
            toolNames: ["catalog"],
            operations: ["read"],
          },
        },
      ],
    },
    lifecycle: {
      state: "draft",
      versionNumber: 1,
      revision: 1,
      createdBy: "identity-verified",
      lastModifiedBy: "identity-verified",
      createdAt: "2026-01-01T00:00:00.000Z",
      lastModifiedAt: "2026-01-01T00:00:00.000Z",
    },
  };
  const versionPage: PolicyVersionPage = {
    items: [version],
    nextAfterVersionNumber: null,
  };
  const secondVersion: PolicyVersionRecord = {
    ...version,
    definition: { ...version.definition, policyVersion: "2" },
    lifecycle: { ...version.lifecycle, versionNumber: 2 },
  };
  const lifecycleEvents: PolicyLifecycleEvent[] = [
    {
      eventId: "event-a",
      tenantId: "tenant-1",
      policyId: "policy-a",
      versionNumber: 1,
      actorId: "identity-verified",
      action: "POLICY_CREATED",
      timestamp: "2026-01-01T00:00:00.000000Z",
      outcome: "SUCCEEDED",
      revision: 1,
      aggregateRevision: 1,
      reasonCode: "CREATED",
    },
    {
      eventId: "event-b",
      tenantId: "tenant-1",
      policyId: "policy-a",
      versionNumber: 2,
      actorId: "identity-verified",
      action: "VERSION_CREATED",
      timestamp: "2026-01-01T00:00:00.000000Z",
      outcome: "SUCCEEDED",
      revision: 1,
      aggregateRevision: 2,
      reasonCode: "VERSION_CREATED",
    },
  ];
  const eventPage: PolicyEventPage = {
    items: lifecycleEvents,
    nextCursor: null,
  };

  function authenticatedApp(
    listPolicySummaries: (
      actor: unknown,
      afterPolicyId?: unknown,
      limit?: unknown,
    ) => Promise<PolicySummaryPage>,
    getPolicySummary: (
      actor: unknown,
      policyId: string,
    ) => Promise<PolicySummary> = async () => summary,
    listVersionPage: (
      actor: unknown,
      policyId: string,
      afterVersionNumber?: unknown,
      limit?: unknown,
    ) => Promise<PolicyVersionPage> = async () => ({
      items: [],
      nextAfterVersionNumber: null,
    }),
    getVersion: (
      actor: unknown,
      policyId: string,
      versionNumber: number,
    ) => Promise<PolicyVersionRecord> = async () => version,
    listEventPage: (
      actor: unknown,
      policyId: string,
      afterCursor?: unknown,
      limit?: unknown,
    ) => Promise<PolicyEventPage> = async () => ({
      items: [],
      nextCursor: null,
    }),
  ) {
    const app = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader(value) {
            if (value !== "Bearer valid-token") {
              throw new AuthenticationRejected();
            }
            return principal;
          },
        },
        policyManagementService: {
          listPolicySummaries,
          getPolicySummary,
          listVersionPage,
          getVersion,
          listEventPage,
        },
      },
    );
    apps.push(app);
    return app;
  }

  function policyCreateApp(authenticate: "valid" | "rejected" = "valid") {
    const app = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader(value) {
            if (authenticate !== "valid" || value !== "Bearer valid-token") {
              throw new AuthenticationRejected();
            }
            return principal;
          },
        },
        hmacKeyRing: {
          currentKeyId: "test-key",
          generateDigest() {
            return { keyId: "test-key", digest: "A".repeat(43) };
          },
          verifyDigest() {
            return "MATCH";
          },
        },
        idempotencyReservationWaitMilliseconds: 100,
        policyManagementService: {
          async createPolicyIdempotently(actor, prepareRequest) {
            expect(actor).toEqual({
              actorId: "identity-verified",
              tenantId: "tenant-1",
            });
            prepareRequest();
            return { outcome: "CREATED", record: version };
          },
          listPolicySummaries: async () => page,
          getPolicySummary: async () => summary,
          listVersionPage: async () => versionPage,
          getVersion: async () => version,
          listEventPage: async () => eventPage,
        },
      },
    );
    apps.push(app);
    return app;
  }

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

  it("configures the API request-body limit at 1 MiB and rejects oversized payloads", async () => {
    const app = buildApp({ logger: false });
    apps.push(app);

    expect(app.initialConfig.bodyLimit).toBe(1_048_576);

    const response = await app.inject({
      method: "POST",
      url: "/v1/tenants",
      headers: { "content-type": "application/json" },
      payload: `{"displayName":"${"x".repeat(1_048_576)}"}`,
    });

    expect(response.statusCode).toBe(413);
    expect(response.json()).toEqual({
      error: {
        code: "PAYLOAD_TOO_LARGE",
        message: "Request payload exceeds the API size limit.",
      },
    });
  });

  it("creates policies only with one well-formed Idempotency-Key header", async () => {
    const app = policyCreateApp();
    const baseRequest = {
      method: "POST" as const,
      url: "/v1/tenants/tenant-1/policies",
      headers: {
        authorization: "Bearer valid-token",
        "content-type": "application/json",
      },
      payload: JSON.stringify({ name: "Policy", rules: [] }),
    };

    for (const invalidKey of [
      undefined,
      "",
      "A".repeat(21),
      "A".repeat(129),
      "A".repeat(21) + "!",
      ` ${"A".repeat(22)}`,
      `${"A".repeat(22)},${"B".repeat(22)}`,
      `${"A".repeat(22)}\n`,
    ]) {
      const response = await app.inject({
        ...baseRequest,
        headers: {
          ...baseRequest.headers,
          ...(invalidKey === undefined
            ? {}
            : { "idempotency-key": invalidKey }),
        },
      });
      expect(response.statusCode).toBe(400);
      expect(response.json().error.code).toBe("INVALID_IDEMPOTENCY_KEY");
    }

    const repeated = await app.inject({
      ...baseRequest,
      headers: {
        ...baseRequest.headers,
        "idempotency-key": ["A".repeat(22), "B".repeat(22)],
      },
    });
    expect(repeated.statusCode).toBe(400);
    expect(repeated.json().error.code).toBe("INVALID_IDEMPOTENCY_KEY");

    const created = await app.inject({
      ...baseRequest,
      headers: {
        ...baseRequest.headers,
        "idempotency-key": "A".repeat(22),
      },
    });
    expect(created.statusCode).toBe(201);
    expect(created.headers.location).toBe(
      "/v1/tenants/tenant-1/policies/policy-a/versions/1",
    );
  });

  it("fails closed when policy idempotency keys or bounded wait are unavailable", async () => {
    const keyRing = createHmacKeyRing({
      currentKeyId: "configuration-test",
      keys: [
        {
          id: "configuration-test",
          secret: Buffer.alloc(32, 77).toString("base64url"),
        },
      ],
    });

    for (const missing of ["key-ring", "wait"] as const) {
      let createCalls = 0;
      const app = buildApp(
        { logger: false },
        {
          identityAuthenticator: {
            async authenticateAuthorizationHeader() {
              return principal;
            },
          },
          ...(missing === "key-ring" ? {} : { hmacKeyRing: keyRing }),
          ...(missing === "wait"
            ? {}
            : { idempotencyReservationWaitMilliseconds: 100 }),
          policyManagementService: {
            async createPolicyIdempotently() {
              createCalls += 1;
              throw new Error("unexpected create call");
            },
            async listPolicySummaries() {
              return page;
            },
            async getPolicySummary() {
              return summary;
            },
            async listVersionPage() {
              return versionPage;
            },
            async getVersion() {
              return version;
            },
            async listEventPage() {
              return eventPage;
            },
          },
        },
      );
      apps.push(app);

      const response = await app.inject({
        method: "POST",
        url: "/v1/tenants/tenant-1/policies",
        headers: {
          authorization: "Bearer valid-token",
          "content-type": "application/json",
          "idempotency-key": "A".repeat(22),
        },
        payload: JSON.stringify({ name: "Policy", rules: [] }),
      });

      expect(response.statusCode).toBe(503);
      expect(response.json().error.code).toBe("SERVICE_UNAVAILABLE");
      expect(createCalls).toBe(0);
    }
  });

  it("rejects duplicate, malformed, invalid UTF-8, and oversized raw policy JSON", async () => {
    const app = policyCreateApp();
    const request = {
      method: "POST" as const,
      url: "/v1/tenants/tenant-1/policies",
      headers: {
        authorization: "Bearer valid-token",
        "content-type": "application/json",
        "idempotency-key": "A".repeat(22),
      },
    };

    for (const payload of [
      '{"name":"P","name":"P","rules":[]}',
      '{"name":"P","\\u006eame":"P","rules":[]}',
      '{"name":"P","rules":[{"ruleId":"r","effect":"DENY","priority":1,"match":{"x":1,"x":1}}]}',
      '{"name":',
      '{"name":"P","rules":[]} true',
      Buffer.from([0xff]),
    ]) {
      const response = await app.inject({
        ...request,
        payload,
      });
      expect(response.statusCode).toBe(400);
      expect(response.json().error.code).toBe("INVALID_REQUEST");
    }

    const oversized = await app.inject({
      ...request,
      payload: `{"name":"${"x".repeat(1_048_576)}","rules":[]}`,
    });
    expect(oversized.statusCode).toBe(413);
  });

  it("returns the documented safe error for unsupported policy content types", async () => {
    const app = policyCreateApp();
    const response = await app.inject({
      method: "POST",
      url: "/v1/tenants/tenant-1/policies",
      headers: {
        authorization: "Bearer valid-token",
        "content-type": "text/plain",
        "idempotency-key": "A".repeat(22),
      },
      payload: "UnsupportedContentCanary",
    });

    expect(response.statusCode).toBe(415);
    expect(response.json()).toEqual({
      error: {
        code: "UNSUPPORTED_MEDIA_TYPE",
        message: "Content type must be application/json.",
      },
    });
    expect(response.body).not.toContain("UnsupportedContentCanary");
  });

  it("authenticates before accepting caller-controlled identity or tenant fields", async () => {
    const unauthenticated = policyCreateApp("rejected");
    const rejected = await unauthenticated.inject({
      method: "POST",
      url: "/v1/tenants/tenant-1/policies",
      headers: {
        authorization: "Bearer invalid-token",
        "content-type": "application/json",
        "idempotency-key": "A".repeat(22),
      },
      payload: JSON.stringify({ name: "Policy", rules: [] }),
    });
    expect(rejected.statusCode).toBe(401);

    const app = policyCreateApp();
    const injected = await app.inject({
      method: "POST",
      url: "/v1/tenants/tenant-1/policies",
      headers: {
        authorization: "Bearer valid-token",
        "content-type": "application/json",
        "idempotency-key": "A".repeat(22),
      },
      payload: JSON.stringify({
        name: "Policy",
        rules: [],
        tenantId: "tenant-attacker",
        actorId: "identity-attacker",
        role: "owner",
        permissions: ["policy:create"],
      }),
    });
    expect(injected.statusCode).toBe(400);
  });

  it("redacts idempotency headers and excludes sensitive payload data from logs", async () => {
    const stream = new PassThrough();
    let output = "";
    stream.on("data", (chunk: Buffer) => {
      output += chunk.toString("utf8");
    });
    const secret = Buffer.alloc(32, 87);
    const keyRing = createHmacKeyRing({
      currentKeyId: "logging-test",
      keys: [{ id: "logging-test", secret: secret.toString("base64url") }],
    });
    const app = buildApp(
      { logger: { level: "info", stream } },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            return principal;
          },
        },
        hmacKeyRing: keyRing,
        idempotencyReservationWaitMilliseconds: 100,
        policyManagementService: {
          async createPolicyIdempotently(_actor, prepareRequest) {
            prepareRequest();
            return { outcome: "CREATED", record: version };
          },
          listPolicySummaries: async () => page,
          getPolicySummary: async () => summary,
          listVersionPage: async () => versionPage,
          getVersion: async () => version,
          listEventPage: async () => eventPage,
        },
      },
    );
    apps.push(app);

    const rawKey = "LogCanaryKey-01234567890123456789";
    const body = JSON.stringify({
      name: "SensitivePolicyBodyCanary",
      description: "SensitivePolicyDescriptionCanary",
      rules: [],
    });
    const digest = keyRing.generateDigest(
      '{"name":"SensitivePolicyBodyCanary","rules":[]}',
      "policy.create.v1",
    );
    const response = await app.inject({
      method: "POST",
      url: "/v1/tenants/tenant-1/policies",
      headers: {
        authorization: "Bearer valid-token",
        "content-type": "application/json",
        "idempotency-key": rawKey,
      },
      payload: body,
    });
    await new Promise<void>((resolve) => setImmediate(resolve));

    expect(response.statusCode).toBe(201);
    expect(output).not.toContain(rawKey);
    expect(output).not.toContain(body);
    expect(output).not.toContain("SensitivePolicyBodyCanary");
    expect(output).not.toContain("SensitivePolicyDescriptionCanary");
    expect(output).not.toContain(secret.toString("base64url"));
    expect(output).not.toContain(digest.digest);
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

  it("keeps tenant creation disabled and fails closed when authentication is unavailable", async () => {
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
    expect(denied.statusCode).toBe(403);
    expect(denied.json().error.code).toBe("TENANT_CREATION_DISABLED");
  });

  it("does not let authenticated requests bypass the disabled tenant-creation boundary", async () => {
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
    expect(invalid.statusCode).toBe(403);
    expect(invalid.json().error.code).toBe("TENANT_CREATION_DISABLED");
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

  it("lists policy summaries using verified identity and the requested tenant", async () => {
    const calls: Array<{
      actor: unknown;
      cursor: unknown;
      limit: unknown;
    }> = [];
    const app = authenticatedApp(async (actor, cursor, limit) => {
      calls.push({ actor, cursor, limit });
      return page;
    });

    const response = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies",
      headers: { authorization: "Bearer valid-token" },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      tenantId: "tenant-1",
      ...page,
    });
    expect(response.body).not.toContain("definition");
    expect(calls).toEqual([
      {
        actor: { actorId: "identity-verified", tenantId: "tenant-1" },
        cursor: undefined,
        limit: 50,
      },
    ]);
  });

  it("passes validated custom pagination for subsequent pages", async () => {
    const calls: Array<[unknown, unknown, unknown]> = [];
    const app = authenticatedApp(async (actor, cursor, limit) => {
      calls.push([actor, cursor, limit]);
      return {
        items: [],
        nextAfterPolicyId: null,
      };
    });
    const response = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies?limit=7&afterPolicyId=policy-z",
      headers: { authorization: "Bearer valid-token" },
    });

    expect(response.statusCode).toBe(200);
    expect(calls).toEqual([
      [{ actorId: "identity-verified", tenantId: "tenant-1" }, "policy-z", 7],
    ]);
  });

  it("retrieves a policy summary using the verified identity and requested scope", async () => {
    const calls: Array<[unknown, string]> = [];
    const app = authenticatedApp(
      async () => page,
      async (actor, policyId) => {
        calls.push([actor, policyId]);
        return summary;
      },
    );

    const response = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a",
      headers: { authorization: "Bearer valid-token" },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(summary);
    expect(response.body).not.toContain("definition");
    expect(calls).toEqual([
      [{ actorId: "identity-verified", tenantId: "tenant-1" }, "policy-a"],
    ]);
  });

  it("lists policy versions with validated exclusive pagination and scope", async () => {
    const calls: Array<[unknown, string, unknown, unknown]> = [];
    const app = authenticatedApp(
      async () => page,
      async () => summary,
      async (actor, policyId, afterVersionNumber, limit) => {
        calls.push([actor, policyId, afterVersionNumber, limit]);
        return { items: [secondVersion], nextAfterVersionNumber: null };
      },
    );
    const response = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/versions?limit=1&afterVersionNumber=1",
      headers: { authorization: "Bearer valid-token" },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      tenantId: "tenant-1",
      policyId: "policy-a",
      items: [secondVersion],
      nextAfterVersionNumber: null,
    });
    expect(response.body).not.toContain("nextAfterPolicyId");
    expect(calls).toEqual([
      [
        { actorId: "identity-verified", tenantId: "tenant-1" },
        "policy-a",
        1,
        1,
      ],
    ]);
  });

  it("uses the documented default policy-version page size", async () => {
    const calls: Array<[unknown, string, unknown, unknown]> = [];
    const app = authenticatedApp(
      async () => page,
      async () => summary,
      async (actor, policyId, afterVersionNumber, limit) => {
        calls.push([actor, policyId, afterVersionNumber, limit]);
        return { items: [], nextAfterVersionNumber: null };
      },
    );
    const response = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/versions",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({
      tenantId: "tenant-1",
      policyId: "policy-a",
      items: [],
      nextAfterVersionNumber: null,
    });
    expect(calls).toEqual([
      [
        { actorId: "identity-verified", tenantId: "tenant-1" },
        "policy-a",
        undefined,
        50,
      ],
    ]);
  });

  it("rejects malformed version-list paths, cursors, limits and unknown query fields", async () => {
    let serviceCalls = 0;
    const app = authenticatedApp(
      async () => page,
      async () => summary,
      async () => {
        serviceCalls += 1;
        return versionPage;
      },
    );
    for (const url of [
      "/v1/tenants/bad%20tenant/policies/policy-a/versions",
      "/v1/tenants/tenant-1/policies/bad%20policy/versions",
      "/v1/tenants/tenant-1/policies/policy-a/versions?limit=0",
      "/v1/tenants/tenant-1/policies/policy-a/versions?limit=101",
      "/v1/tenants/tenant-1/policies/policy-a/versions?limit=01",
      "/v1/tenants/tenant-1/policies/policy-a/versions?afterVersionNumber=0",
      "/v1/tenants/tenant-1/policies/policy-a/versions?afterVersionNumber=1.5",
      "/v1/tenants/tenant-1/policies/policy-a/versions?afterVersionNumber=2147483648",
      "/v1/tenants/tenant-1/policies/policy-a/versions?role=owner",
    ]) {
      const response = await app.inject({
        method: "GET",
        url,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(400);
      expect(response.json().error.code).toBe("INVALID_REQUEST");
    }
    expect(serviceCalls).toBe(0);
  });

  it("retrieves a version record and validates tenant, policy, and version number", async () => {
    const calls: Array<[unknown, string, number]> = [];
    const app = authenticatedApp(
      async () => page,
      async () => summary,
      async () => versionPage,
      async (actor, policyId, versionNumber) => {
        calls.push([actor, policyId, versionNumber]);
        return version;
      },
    );
    const response = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/versions/1",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual(version);
    expect(calls).toEqual([
      [{ actorId: "identity-verified", tenantId: "tenant-1" }, "policy-a", 1],
    ]);

    for (const url of [
      "/v1/tenants/tenant-1/policies/policy-a/versions/0",
      "/v1/tenants/tenant-1/policies/policy-a/versions/01",
      "/v1/tenants/tenant-1/policies/policy-a/versions/1.5",
      "/v1/tenants/tenant-1/policies/policy-a/versions/2147483648",
      "/v1/tenants/tenant-1/policies/policy-a/versions/1?actorId=caller",
    ]) {
      const invalid = await app.inject({
        method: "GET",
        url,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(invalid.statusCode).toBe(400);
    }
  });

  it("maps version denials and dependency failures to safe responses", async () => {
    const denied = authenticatedApp(
      async () => page,
      async () => summary,
      async () => {
        throw new PolicyManagementError("AUTHORIZATION_DENIED");
      },
      async () => {
        throw new PolicyManagementError("AUTHORIZATION_DENIED");
      },
    );
    const unavailable = authenticatedApp(
      async () => page,
      async () => summary,
      async () => {
        throw new PolicyManagementError("AUTHORIZATION_UNAVAILABLE");
      },
      async () => {
        throw new PolicyPostgresUnavailable();
      },
    );
    const databaseUnavailable = authenticatedApp(
      async () => page,
      async () => summary,
      async () => {
        throw new PolicyPostgresUnavailable();
      },
      async () => {
        throw new PolicyPostgresUnavailable();
      },
    );
    const missingVersion = authenticatedApp(
      async () => page,
      async () => summary,
      async () => {
        throw new PolicyManagementError("NOT_FOUND");
      },
      async () => {
        throw new PolicyManagementError("NOT_FOUND");
      },
    );
    for (const route of [
      "/v1/tenants/tenant-1/policies/policy-secret/versions",
      "/v1/tenants/tenant-1/policies/policy-secret/versions/1",
    ]) {
      const noCredentials = await denied.inject({ method: "GET", url: route });
      expect(noCredentials.statusCode).toBe(401);
      const invalidCredentials = await denied.inject({
        method: "GET",
        url: route,
        headers: { authorization: "Bearer invalid-token" },
      });
      expect(invalidCredentials.statusCode).toBe(401);
      const forbidden = await denied.inject({
        method: "GET",
        url: route,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(forbidden.statusCode).toBe(404);
      expect(forbidden.body).not.toContain("policy-secret");
      const notFound = await missingVersion.inject({
        method: "GET",
        url: route,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(notFound.statusCode).toBe(404);
      expect(notFound.body).not.toContain("policy-secret");
      const offline = await unavailable.inject({
        method: "GET",
        url: route,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(offline.statusCode).toBe(503);
      expect(offline.body).not.toContain("policy-secret");
      const databaseOffline = await databaseUnavailable.inject({
        method: "GET",
        url: route,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(databaseOffline.statusCode).toBe(503);
      expect(databaseOffline.body).not.toContain("policy-secret");
    }

    const malformedResult = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({
        items: [
          {
            ...version,
            definition: { ...version.definition, tenantId: "tenant-foreign" },
          },
        ],
        nextAfterVersionNumber: 1,
      }),
      async () => ({
        ...version,
        definition: { ...version.definition, tenantId: "tenant-foreign" },
      }),
    );
    const badHistory = await malformedResult.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/versions",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(badHistory.statusCode).toBe(500);
    expect(badHistory.body).not.toContain("tenant-foreign");
    const badDetail = await malformedResult.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/versions/1",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(badDetail.statusCode).toBe(500);
    expect(badDetail.body).not.toContain("tenant-foreign");

    const missingService = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            return principal;
          },
        },
      },
    );
    apps.push(missingService);
    for (const route of [
      "/v1/tenants/tenant-1/policies/policy-a/versions",
      "/v1/tenants/tenant-1/policies/policy-a/versions/1",
    ]) {
      const response = await missingService.inject({
        method: "GET",
        url: route,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(503);
    }
  });

  it("retrieves lifecycle events in cursor order with the documented response", async () => {
    const calls: Array<[unknown, string, unknown, unknown]> = [];
    const app = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async (actor, policyId, afterCursor, limit) => {
        calls.push([actor, policyId, afterCursor, limit]);
        if (afterCursor === undefined) {
          return {
            items: [lifecycleEvents[0]!],
            nextCursor: {
              timestamp: lifecycleEvents[0]!.timestamp,
              eventId: lifecycleEvents[0]!.eventId,
            },
          };
        }
        return { items: [lifecycleEvents[1]!], nextCursor: null };
      },
    );
    const first = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/events?limit=1",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(first.statusCode).toBe(200);
    expect(first.json()).toEqual({
      tenantId: "tenant-1",
      policyId: "policy-a",
      items: [lifecycleEvents[0]],
      nextCursor: {
        timestamp: lifecycleEvents[0]!.timestamp,
        eventId: lifecycleEvents[0]!.eventId,
      },
    });
    const cursor = new URLSearchParams({
      afterTimestamp: lifecycleEvents[0]!.timestamp,
      afterEventId: lifecycleEvents[0]!.eventId,
      limit: "1",
    });
    const second = await app.inject({
      method: "GET",
      url: `/v1/tenants/tenant-1/policies/policy-a/events?${cursor.toString()}`,
      headers: { authorization: "Bearer valid-token" },
    });
    expect(second.statusCode).toBe(200);
    expect(second.json()).toEqual({
      tenantId: "tenant-1",
      policyId: "policy-a",
      items: [lifecycleEvents[1]],
      nextCursor: null,
    });
    expect(calls).toEqual([
      [
        { actorId: "identity-verified", tenantId: "tenant-1" },
        "policy-a",
        undefined,
        1,
      ],
      [
        { actorId: "identity-verified", tenantId: "tenant-1" },
        "policy-a",
        {
          timestamp: lifecycleEvents[0]!.timestamp,
          eventId: lifecycleEvents[0]!.eventId,
        },
        1,
      ],
    ]);
  });

  it("uses the documented default event page size", async () => {
    let receivedLimit: unknown;
    const app = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async (_actor, _policyId, _cursor, limit) => {
        receivedLimit = limit;
        return eventPage;
      },
    );
    const response = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/events",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(response.statusCode).toBe(200);
    expect(receivedLimit).toBe(50);
  });

  it("rejects malformed lifecycle-event paths, cursors, page sizes, and extra query fields", async () => {
    let serviceCalls = 0;
    const app = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async () => {
        serviceCalls += 1;
        return eventPage;
      },
    );
    for (const url of [
      "/v1/tenants/bad%20tenant/policies/policy-a/events",
      "/v1/tenants/tenant-1/policies/bad%20policy/events",
      "/v1/tenants/tenant-1/policies/policy-a/events?limit=0",
      "/v1/tenants/tenant-1/policies/policy-a/events?limit=101",
      "/v1/tenants/tenant-1/policies/policy-a/events?limit=01",
      "/v1/tenants/tenant-1/policies/policy-a/events?afterTimestamp=2026-01-01T00%3A00%3A00.000Z",
      "/v1/tenants/tenant-1/policies/policy-a/events?afterEventId=event-a",
      "/v1/tenants/tenant-1/policies/policy-a/events?afterTimestamp=bad&afterEventId=event-a",
      "/v1/tenants/tenant-1/policies/policy-a/events?afterTimestamp=2026-01-01T00%3A00%3A00Z&afterEventId=bad%20event",
      "/v1/tenants/tenant-1/policies/policy-a/events?role=owner",
    ]) {
      const response = await app.inject({
        method: "GET",
        url,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(400);
      expect(response.json().error.code).toBe("INVALID_REQUEST");
    }
    expect(serviceCalls).toBe(0);
  });

  it("fails closed and returns generic event errors without leaking identifiers", async () => {
    const denied = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async () => {
        throw new PolicyManagementError("AUTHORIZATION_DENIED");
      },
    );
    const missingPolicy = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async () => {
        throw new PolicyManagementError("NOT_FOUND");
      },
    );
    const unavailable = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async () => {
        throw new PolicyPostgresUnavailable();
      },
    );
    const authorizationUnavailable = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async () => {
        throw new PolicyManagementError("AUTHORIZATION_UNAVAILABLE");
      },
    );
    for (const [app, statusCode] of [
      [denied, 404],
      [missingPolicy, 404],
      [unavailable, 503],
      [authorizationUnavailable, 503],
    ] as const) {
      const response = await app.inject({
        method: "GET",
        url: "/v1/tenants/tenant-1/policies/policy-secret/events",
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(statusCode);
      expect(response.body).not.toContain("policy-secret");
      expect(response.body).not.toContain("event-a");
    }
    for (const authorization of [undefined, "Bearer invalid-token"]) {
      const response = await denied.inject({
        method: "GET",
        url: "/v1/tenants/tenant-1/policies/policy-a/events",
        ...(authorization === undefined ? {} : { headers: { authorization } }),
      });
      expect(response.statusCode).toBe(401);
    }

    const authenticationUnavailable = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            throw new AuthenticationUnavailable();
          },
        },
        policyManagementService: {
          listPolicySummaries: async () => page,
          getPolicySummary: async () => summary,
          listVersionPage: async () => versionPage,
          getVersion: async () => version,
          listEventPage: async () => eventPage,
        },
      },
    );
    apps.push(authenticationUnavailable);
    const unavailableAuthenticationResponse =
      await authenticationUnavailable.inject({
        method: "GET",
        url: "/v1/tenants/tenant-1/policies/policy-a/events",
        headers: { authorization: "Bearer valid-token" },
      });
    expect(unavailableAuthenticationResponse.statusCode).toBe(503);

    const malformedResult = authenticatedApp(
      async () => page,
      async () => summary,
      async () => ({ items: [], nextAfterVersionNumber: null }),
      async () => version,
      async () => ({
        items: [
          {
            ...lifecycleEvents[0]!,
            tenantId: "tenant-foreign",
            eventId: "event-secret",
          },
        ],
        nextCursor: null,
      }),
    );
    const invalid = await malformedResult.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/events",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(invalid.statusCode).toBe(500);
    expect(invalid.body).not.toContain("tenant-foreign");
    expect(invalid.body).not.toContain("event-secret");

    const missingService = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            return principal;
          },
        },
      },
    );
    apps.push(missingService);
    const unavailableService = await missingService.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a/events",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(unavailableService.statusCode).toBe(503);
  });

  it("rejects malformed detail identifiers and unsupported query properties", async () => {
    let serviceCalls = 0;
    const app = authenticatedApp(
      async () => page,
      async () => {
        serviceCalls += 1;
        return summary;
      },
    );
    for (const url of [
      "/v1/tenants/bad%20tenant/policies/policy-a/versions/1",
      "/v1/tenants/tenant-1/policies/bad%20policy/versions/1",
      "/v1/tenants/bad%20tenant/policies/policy-a",
      "/v1/tenants/tenant-1/policies/bad%20policy",
      "/v1/tenants/tenant-1/policies/policy-a?role=owner",
    ]) {
      const response = await app.inject({
        method: "GET",
        url,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(400);
      expect(response.json().error.code).toBe("INVALID_REQUEST");
    }
    const collectionPath = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(collectionPath.statusCode).toBe(200);
    expect(serviceCalls).toBe(0);
  });

  it("requires authentication and hides denied or missing policy details", async () => {
    let serviceCalls = 0;
    const denied = authenticatedApp(
      async () => page,
      async () => {
        serviceCalls += 1;
        throw new PolicyManagementError("AUTHORIZATION_DENIED");
      },
    );
    const missing = authenticatedApp(
      async () => page,
      async () => {
        throw new PolicyManagementError("NOT_FOUND");
      },
    );
    for (const app of [denied, missing]) {
      const response = await app.inject({
        method: "GET",
        url: "/v1/tenants/tenant-1/policies/policy-secret",
        headers:
          app === denied
            ? { authorization: "Bearer valid-token" }
            : { authorization: "Bearer invalid-token" },
      });
      if (app === missing) {
        expect(response.statusCode).toBe(401);
      } else {
        expect(response.statusCode).toBe(404);
        expect(response.body).not.toContain("policy-secret");
      }
    }
    const unauthenticated = await denied.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a",
    });
    expect(unauthenticated.statusCode).toBe(401);
    expect(serviceCalls).toBe(1);
  });

  it("rejects summary leakage and maps detail dependency failures safely", async () => {
    const foreignSummary = authenticatedApp(
      async () => page,
      async () => ({
        ...summary,
        tenantId: "tenant-foreign",
        policyId: "policy-foreign",
      }),
    );
    const authorizationUnavailable = authenticatedApp(
      async () => page,
      async () => {
        throw new PolicyManagementError("AUTHORIZATION_UNAVAILABLE");
      },
    );
    const persistenceUnavailable = authenticatedApp(
      async () => page,
      async () => {
        throw new PolicyPostgresUnavailable();
      },
    );
    const unexpected = authenticatedApp(
      async () => page,
      async () => {
        throw new Error("sensitive database detail");
      },
    );

    const leakage = await foreignSummary.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(leakage.statusCode).toBe(500);
    expect(leakage.body).not.toContain("tenant-foreign");
    expect(leakage.body).not.toContain("policy-foreign");

    for (const app of [authorizationUnavailable, persistenceUnavailable]) {
      const response = await app.inject({
        method: "GET",
        url: "/v1/tenants/tenant-1/policies/policy-a",
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(503);
    }
    const internalError = await unexpected.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(internalError.statusCode).toBe(500);
    expect(internalError.body).not.toContain("sensitive database detail");
  });

  it("rejects malformed or unknown query and path values", async () => {
    let serviceCalls = 0;
    const app = authenticatedApp(async () => {
      serviceCalls += 1;
      return page;
    });
    const invalidUrls = [
      "/v1/tenants/tenant-1/policies?limit=0",
      "/v1/tenants/tenant-1/policies?limit=101",
      "/v1/tenants/tenant-1/policies?limit=1.5",
      "/v1/tenants/tenant-1/policies?limit=01",
      "/v1/tenants/tenant-1/policies?afterPolicyId=bad%20cursor",
      "/v1/tenants/tenant-1/policies?actorId=caller&role=owner",
      "/v1/tenants/bad%20tenant/policies",
    ];

    for (const url of invalidUrls) {
      const response = await app.inject({
        method: "GET",
        url,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(400);
      expect(response.json()).toEqual({
        error: {
          code: "INVALID_REQUEST",
          message: "Request validation failed.",
        },
      });
    }
    expect(serviceCalls).toBe(0);
  });

  it("requires authentication and reports inaccessible tenants generically", async () => {
    let serviceCalls = 0;
    const app = authenticatedApp(async () => {
      serviceCalls += 1;
      throw new PolicyManagementError("AUTHORIZATION_DENIED");
    });
    const missing = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies",
    });
    expect(missing.statusCode).toBe(401);
    expect(missing.json().error.code).toBe("UNAUTHENTICATED");

    const invalid = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies",
      headers: { authorization: "Bearer invalid-token" },
    });
    expect(invalid.statusCode).toBe(401);

    const inaccessible = await app.inject({
      method: "GET",
      url: "/v1/tenants/tenant-2/policies",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(inaccessible.statusCode).toBe(404);
    expect(inaccessible.json()).toEqual({
      error: {
        code: "RESOURCE_NOT_FOUND",
        message: "Tenant or resource was not found.",
      },
    });
    expect(serviceCalls).toBe(1);
  });

  it("fails closed for missing service, unavailable authorization, and unavailable persistence", async () => {
    const missingService = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            return principal;
          },
        },
      },
    );
    const authorizationUnavailable = authenticatedApp(async () => {
      throw new PolicyManagementError("AUTHORIZATION_UNAVAILABLE");
    });
    const persistenceUnavailable = authenticatedApp(async () => {
      throw new PolicyPostgresUnavailable();
    });
    const authenticationUnavailable = buildApp(
      { logger: false },
      {
        identityAuthenticator: {
          async authenticateAuthorizationHeader() {
            throw new AuthenticationUnavailable();
          },
        },
        policyManagementService: {
          async listPolicySummaries() {
            return page;
          },
          async getPolicySummary() {
            return summary;
          },
          async listVersionPage() {
            return { items: [], nextAfterVersionNumber: null };
          },
          async getVersion() {
            return version;
          },
          async listEventPage() {
            return eventPage;
          },
        },
      },
    );
    apps.push(missingService, authenticationUnavailable);

    const missingDetailService = await missingService.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies/policy-a",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(missingDetailService.statusCode).toBe(503);
    for (const route of [
      "/v1/tenants/tenant-1/policies/policy-a/versions",
      "/v1/tenants/tenant-1/policies/policy-a/versions/1",
    ]) {
      const missingVersionService = await missingService.inject({
        method: "GET",
        url: route,
        headers: { authorization: "Bearer valid-token" },
      });
      expect(missingVersionService.statusCode).toBe(503);
    }

    for (const app of [
      missingService,
      authorizationUnavailable,
      persistenceUnavailable,
      authenticationUnavailable,
    ]) {
      const response = await app.inject({
        method: "GET",
        url: "/v1/tenants/tenant-1/policies",
        headers: { authorization: "Bearer valid-token" },
      });
      expect(response.statusCode).toBe(503);
      expect(response.json().error.code).toMatch(
        /^(SERVICE_UNAVAILABLE|AUTHENTICATION_UNAVAILABLE)$/,
      );
    }
  });

  it("does not return or leak malformed service results or unexpected errors", async () => {
    const malformed = authenticatedApp(async () => ({
      items: [
        {
          ...page.items[0]!,
          tenantId: "tenant-foreign",
        },
      ],
      nextAfterPolicyId: null,
    }));
    const failed = authenticatedApp(async () => {
      throw new Error("sensitive SQL and policy details");
    });

    const invalidResult = await malformed.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(invalidResult.statusCode).toBe(500);
    expect(invalidResult.body).not.toContain("tenant-foreign");

    const internalError = await failed.inject({
      method: "GET",
      url: "/v1/tenants/tenant-1/policies",
      headers: { authorization: "Bearer valid-token" },
    });
    expect(internalError.statusCode).toBe(500);
    expect(internalError.body).not.toContain("sensitive SQL");
  });
});
