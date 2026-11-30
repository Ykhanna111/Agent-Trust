import Fastify, {
  type FastifyReply,
  type FastifyRequest,
  type FastifyServerOptions,
} from "fastify";
import { HealthResponseSchema } from "@agenttrust/contracts";
import { z } from "zod";
import {
  AuthenticationRejected,
  AuthenticationUnavailable,
  type IdentityAuthenticator,
  type TenantMembershipRepresentation,
  type TenantRepresentation,
  type VerifiedPrincipal,
} from "@agenttrust/identity";
import { RequestValidationError } from "./errors.js";
import { validateRequest } from "./validation.js";

declare module "fastify" {
  interface FastifyRequest {
    principal: VerifiedPrincipal | null;
  }
}

export type AppDependencies = {
  identityAuthenticator?: IdentityAuthenticator;
  tenantRepository?: {
    createTenant(
      principal: VerifiedPrincipal,
      input: { displayName: string; description?: string },
    ): Promise<TenantRepresentation>;
    getTenant(
      principal: VerifiedPrincipal,
      tenantId: string,
    ): Promise<TenantRepresentation>;
    listMemberships(
      principal: VerifiedPrincipal,
      tenantId: string,
    ): Promise<TenantMembershipRepresentation[]>;
    createMembership(
      principal: VerifiedPrincipal,
      tenantId: string,
      input: {
        identityId: string;
        role: "admin" | "policy_manager" | "developer" | "auditor" | "viewer";
      },
    ): Promise<TenantMembershipRepresentation>;
    updateMembership(
      principal: VerifiedPrincipal,
      tenantId: string,
      identityId: string,
      input:
        | {
            operation: "change_role";
            role:
              "admin" | "policy_manager" | "developer" | "auditor" | "viewer";
            revision: number;
          }
        | { operation: "suspend"; revision: number }
        | { operation: "reactivate"; revision: number }
        | { operation: "revoke"; revision: number },
    ): Promise<TenantMembershipRepresentation>;
  };
  closeDependencies?: () => Promise<void>;
};

function tenantRepositoryError(error: unknown, reply: FastifyReply) {
  if (error instanceof Error) {
    if (error.name === "TenantPostgresDenied") {
      return reply.code(404).send({
        error: {
          code: "TENANT_NOT_FOUND",
          message: "Tenant or resource was not found.",
        },
      });
    }
    if (error.name === "TenantPostgresConflict") {
      const code =
        (error as Error & { code?: string }).code === "STALE_REVISION"
          ? "STALE_MEMBERSHIP_REVISION"
          : (error as Error & { code?: string }).code === "DUPLICATE"
            ? "MEMBERSHIP_ALREADY_EXISTS"
            : (error as Error & { code?: string }).code === "UNKNOWN_IDENTITY"
              ? "IDENTITY_NOT_FOUND"
              : "MEMBERSHIP_TRANSITION_DENIED";
      return reply.code(409).send({
        error: {
          code,
          message:
            code === "IDENTITY_NOT_FOUND"
              ? "The target identity was not found."
              : "The requested membership change could not be applied.",
        },
      });
    }
  }
  return reply.code(503).send({
    error: {
      code: "TENANT_SERVICE_UNAVAILABLE",
      message: "Tenant service is unavailable.",
    },
  });
}

export function buildApp(
  options: FastifyServerOptions = {},
  dependencies: AppDependencies = {},
): ReturnType<typeof Fastify> {
  const app = Fastify({
    logger: {
      level: "info",
      redact: ["req.headers.authorization", "req.headers.cookie"],
    },
    ...options,
  });
  app.decorateRequest("principal", null);

  app.addHook("onRequest", (request, reply, done) => {
    reply.header("x-request-id", request.id);
    done();
  });

  if (dependencies.closeDependencies !== undefined) {
    app.addHook("onClose", dependencies.closeDependencies);
  }

  app.get("/health", async (_request, reply) => {
    return reply.send(HealthResponseSchema.parse({ status: "ok" }));
  });

  app.get("/v1/me", async (request, reply) => {
    if (dependencies.identityAuthenticator === undefined) {
      return reply.code(503).send({
        error: {
          code: "AUTHENTICATION_UNAVAILABLE",
          message: "Authentication is unavailable.",
        },
      });
    }
    try {
      request.principal =
        await dependencies.identityAuthenticator.authenticateAuthorizationHeader(
          request.headers.authorization,
        );
    } catch (error) {
      if (error instanceof AuthenticationRejected) {
        return reply.code(401).send({
          error: {
            code: "UNAUTHENTICATED",
            message: "Authentication is required.",
          },
        });
      }
      if (error instanceof AuthenticationUnavailable) {
        return reply.code(503).send({
          error: {
            code: "AUTHENTICATION_UNAVAILABLE",
            message: "Authentication is unavailable.",
          },
        });
      }
      request.log.error({ requestId: request.id }, "Authentication failed");
      return reply.code(503).send({
        error: {
          code: "AUTHENTICATION_UNAVAILABLE",
          message: "Authentication is unavailable.",
        },
      });
    }
    const principal = request.principal;
    if (principal === null) {
      return reply.code(401).send({
        error: {
          code: "UNAUTHENTICATED",
          message: "Authentication is required.",
        },
      });
    }
    return reply.send({
      identity: {
        id: principal.identityId,
        issuer: principal.issuer,
        subject: principal.subject,
        status: "active",
      },
      memberships: principal.memberships,
    });
  });

  const CreateTenantSchema = z
    .object({
      displayName: z
        .string()
        .trim()
        .min(2)
        .max(100)
        .regex(/^[^\s].*[^\s]$|^[^\s]$/u),
      description: z.string().trim().max(500).optional(),
    })
    .strict();
  const TenantIdParamsSchema = z
    .object({ tenantId: z.string().min(1).max(128) })
    .strict();
  const MembershipParamsSchema = z
    .object({
      tenantId: z.string().min(1).max(128),
      identityId: z.string().min(1).max(128),
    })
    .strict();
  const CreateMembershipSchema = z
    .object({
      identityId: z.string().trim().min(1).max(128),
      role: z.enum([
        "admin",
        "policy_manager",
        "developer",
        "auditor",
        "viewer",
      ]),
    })
    .strict();
  const UpdateMembershipSchema = z.discriminatedUnion("operation", [
    z
      .object({
        operation: z.literal("change_role"),
        role: z.enum([
          "admin",
          "policy_manager",
          "developer",
          "auditor",
          "viewer",
        ]),
        revision: z.number().int().min(1),
      })
      .strict(),
    z
      .object({
        operation: z.literal("suspend"),
        revision: z.number().int().min(1),
      })
      .strict(),
    z
      .object({
        operation: z.literal("reactivate"),
        revision: z.number().int().min(1),
      })
      .strict(),
    z
      .object({
        operation: z.literal("revoke"),
        revision: z.number().int().min(1),
      })
      .strict(),
  ]);

  async function authenticate(
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<VerifiedPrincipal | undefined> {
    if (dependencies.identityAuthenticator === undefined) {
      await reply.code(503).send({
        error: {
          code: "AUTHENTICATION_UNAVAILABLE",
          message: "Authentication is unavailable.",
        },
      });
      return undefined;
    }
    try {
      const principal =
        await dependencies.identityAuthenticator.authenticateAuthorizationHeader(
          request.headers.authorization,
        );
      request.principal = principal;
      return principal;
    } catch (error) {
      if (error instanceof AuthenticationRejected) {
        await reply.code(401).send({
          error: {
            code: "UNAUTHENTICATED",
            message: "Authentication is required.",
          },
        });
      } else {
        await reply.code(503).send({
          error: {
            code: "AUTHENTICATION_UNAVAILABLE",
            message: "Authentication is unavailable.",
          },
        });
      }
      return undefined;
    }
  }

  app.post("/v1/tenants", async (request, reply) => {
    const principal = await authenticate(request, reply);
    if (
      principal === undefined ||
      dependencies.tenantRepository === undefined
    ) {
      if (principal !== undefined) {
        await reply.code(503).send({
          error: {
            code: "TENANT_SERVICE_UNAVAILABLE",
            message: "Tenant service is unavailable.",
          },
        });
      }
      return;
    }
    const input = validateRequest(CreateTenantSchema, request.body);
    try {
      const tenant = await dependencies.tenantRepository.createTenant(
        principal,
        {
          displayName: input.displayName,
          ...(input.description === undefined
            ? {}
            : { description: input.description }),
        },
      );
      return reply.code(201).send(tenant);
    } catch (error) {
      return tenantRepositoryError(error, reply);
    }
  });

  app.get("/v1/tenants/:tenantId", async (request, reply) => {
    const principal = await authenticate(request, reply);
    if (principal === undefined) return;
    if (dependencies.tenantRepository === undefined) {
      return reply.code(503).send({
        error: {
          code: "TENANT_SERVICE_UNAVAILABLE",
          message: "Tenant service is unavailable.",
        },
      });
    }
    const params = validateRequest(TenantIdParamsSchema, request.params);
    try {
      return reply.send(
        await dependencies.tenantRepository.getTenant(
          principal,
          params.tenantId,
        ),
      );
    } catch (error) {
      return tenantRepositoryError(error, reply);
    }
  });

  app.get("/v1/tenants/:tenantId/memberships", async (request, reply) => {
    const principal = await authenticate(request, reply);
    if (principal === undefined) return;
    if (dependencies.tenantRepository === undefined) {
      return reply.code(503).send({
        error: {
          code: "TENANT_SERVICE_UNAVAILABLE",
          message: "Tenant service is unavailable.",
        },
      });
    }
    const params = validateRequest(TenantIdParamsSchema, request.params);
    try {
      const memberships = await dependencies.tenantRepository.listMemberships(
        principal,
        params.tenantId,
      );
      return reply.send({ memberships });
    } catch (error) {
      return tenantRepositoryError(error, reply);
    }
  });

  app.post("/v1/tenants/:tenantId/memberships", async (request, reply) => {
    const principal = await authenticate(request, reply);
    if (principal === undefined) return;
    if (dependencies.tenantRepository === undefined) {
      return reply.code(503).send({
        error: {
          code: "TENANT_SERVICE_UNAVAILABLE",
          message: "Tenant service is unavailable.",
        },
      });
    }
    const params = validateRequest(TenantIdParamsSchema, request.params);
    const input = validateRequest(CreateMembershipSchema, request.body);
    try {
      const membership = await dependencies.tenantRepository.createMembership(
        principal,
        params.tenantId,
        input,
      );
      return reply.code(201).send(membership);
    } catch (error) {
      return tenantRepositoryError(error, reply);
    }
  });

  app.patch(
    "/v1/tenants/:tenantId/memberships/:identityId",
    async (request, reply) => {
      const principal = await authenticate(request, reply);
      if (principal === undefined) return;
      if (dependencies.tenantRepository === undefined) {
        return reply.code(503).send({
          error: {
            code: "TENANT_SERVICE_UNAVAILABLE",
            message: "Tenant service is unavailable.",
          },
        });
      }
      const params = validateRequest(MembershipParamsSchema, request.params);
      const input = validateRequest(UpdateMembershipSchema, request.body);
      try {
        const membership = await dependencies.tenantRepository.updateMembership(
          principal,
          params.tenantId,
          params.identityId,
          input,
        );
        return reply.send(membership);
      } catch (error) {
        return tenantRepositoryError(error, reply);
      }
    },
  );

  app.setNotFoundHandler((_request, reply) => {
    return reply.code(404).send({
      error: {
        code: "NOT_FOUND",
        message: "Route not found.",
      },
    });
  });

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof RequestValidationError) {
      return reply.code(400).send({
        error: {
          code: "INVALID_REQUEST",
          message: "Request validation failed.",
        },
      });
    }

    const errorName = error instanceof Error ? error.name : "UnknownError";

    request.log.error({ requestId: request.id, errorName }, "Request failed");

    return reply.code(500).send({
      error: {
        code: "INTERNAL_ERROR",
        message: "An unexpected error occurred.",
      },
    });
  });

  return app;
}
