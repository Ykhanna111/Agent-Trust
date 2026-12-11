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
  createPolicyActorContext,
  type IdentityAuthenticator,
  type TenantMembershipRepresentation,
  type TenantRepresentation,
  type VerifiedPrincipal,
} from "@agenttrust/identity";
import {
  PolicyManagementError,
  PolicyManagementService,
  PolicyIdempotencyReservationWaitTimeout,
  PolicyEventCursorSchema,
  PolicyEventPageSchema,
  PolicyLifecycleEventSchema,
  PolicySummaryPageSchema,
  PolicySummarySchema,
  PolicyVersionPageSchema,
  PolicyVersionRecordSchema,
} from "@agenttrust/policy-management";
import { PolicyPostgresUnavailable } from "@agenttrust/policy-postgres";
import { RequestValidationError } from "./errors.js";
import { validateRequest } from "./validation.js";
import {
  API_REQUEST_BODY_LIMIT_BYTES,
  DuplicateJsonPropertyError,
  InvalidPolicyJsonError,
  parsePolicyCreateJsonBytes,
  RequestBodyTooLargeError,
} from "./request-json.js";
import {
  canonicalizePolicyCreateCommand,
  CanonicalizationError,
} from "./request-canonicalization.js";
import {
  fingerprintIdempotencyKey,
  InvalidIdempotencyKeyError,
} from "./idempotency.js";
import {
  generateRequestDigest,
  HmacDigestUnavailableError,
  type HmacKeyRing,
} from "./hmac-key-ring.js";

declare module "fastify" {
  interface FastifyRequest {
    principal: VerifiedPrincipal | null;
  }
}

export type AppDependencies = {
  identityAuthenticator?: IdentityAuthenticator;
  hmacKeyRing?: HmacKeyRing;
  idempotencyReservationWaitMilliseconds?: number;
  policyManagementService?: Pick<
    PolicyManagementService,
    | "getPolicySummary"
    | "getVersion"
    | "listEventPage"
    | "listPolicySummaries"
    | "listVersionPage"
  > &
    Partial<Pick<PolicyManagementService, "createPolicyIdempotently">>;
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

function idempotencyKeyHeader(request: FastifyRequest): string {
  const rawValues: string[] = [];
  for (let index = 0; index < request.raw.rawHeaders.length; index += 2) {
    if (request.raw.rawHeaders[index]?.toLowerCase() === "idempotency-key") {
      const value = request.raw.rawHeaders[index + 1];
      if (value !== undefined) rawValues.push(value);
    }
  }
  const normalized = request.headers["idempotency-key"];
  if (
    rawValues.length !== 1 ||
    typeof normalized !== "string" ||
    normalized !== rawValues[0] ||
    normalized.includes(",")
  ) {
    throw new InvalidIdempotencyKeyError();
  }
  return normalized;
}

export function buildApp(
  options: FastifyServerOptions = {},
  dependencies: AppDependencies = {},
): ReturnType<typeof Fastify> {
  const defaultRedactions = [
    "req.headers.authorization",
    "req.headers.cookie",
    "req.headers.idempotency-key",
  ];
  const configuredRedact =
    typeof options.logger === "object" ? options.logger.redact : undefined;
  const configuredRedactionPaths = Array.isArray(configuredRedact)
    ? configuredRedact
    : (configuredRedact?.paths ?? []);
  const redact = Array.isArray(configuredRedact)
    ? [...new Set([...defaultRedactions, ...configuredRedact])]
    : {
        ...(configuredRedact ?? {}),
        paths: [
          ...new Set([...defaultRedactions, ...configuredRedactionPaths]),
        ],
      };
  const logger =
    options.logger === false
      ? false
      : {
          level: "info" as const,
          ...(typeof options.logger === "object" ? options.logger : {}),
          redact,
        };
  const app = Fastify({
    ...options,
    logger,
    bodyLimit: API_REQUEST_BODY_LIMIT_BYTES,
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

  const TenantIdParamsSchema = z
    .object({ tenantId: z.string().min(1).max(128) })
    .strict();
  const MembershipParamsSchema = z
    .object({
      tenantId: z.string().min(1).max(128),
      identityId: z.string().min(1).max(128),
    })
    .strict();
  const PolicyTenantParamsSchema = z
    .object({
      tenantId: z
        .string()
        .min(1)
        .max(128)
        .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/),
    })
    .strict();
  const PolicyDetailParamsSchema = z
    .object({
      tenantId: PolicyTenantParamsSchema.shape.tenantId,
      policyId: z
        .string()
        .min(1)
        .max(128)
        .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/),
    })
    .strict();
  const PolicyDetailQuerySchema = z.object({}).strict();
  const PolicyVersionDetailParamsSchema = z
    .object({
      tenantId: PolicyTenantParamsSchema.shape.tenantId,
      policyId: PolicyDetailParamsSchema.shape.policyId,
      versionNumber: z
        .string()
        .regex(/^[1-9][0-9]*$/)
        .transform(Number)
        .pipe(z.number().int().min(1).max(2_147_483_647)),
    })
    .strict();
  const PolicyVersionListQuerySchema = z
    .object({
      limit: z
        .string()
        .regex(/^[1-9][0-9]*$/)
        .optional(),
      afterVersionNumber: z
        .string()
        .regex(/^[1-9][0-9]*$/)
        .optional(),
    })
    .strict()
    .transform(({ limit, afterVersionNumber }) => ({
      limit: limit === undefined ? 50 : Number(limit),
      ...(afterVersionNumber === undefined
        ? {}
        : { afterVersionNumber: Number(afterVersionNumber) }),
    }))
    .pipe(
      z
        .object({
          limit: z.number().int().min(1).max(100),
          afterVersionNumber: z
            .number()
            .int()
            .min(1)
            .max(2_147_483_647)
            .optional(),
        })
        .strict(),
    );
  const PolicyEventListQuerySchema = z
    .object({
      limit: z
        .string()
        .regex(/^[1-9][0-9]*$/)
        .optional(),
      afterTimestamp: PolicyLifecycleEventSchema.shape.timestamp.optional(),
      afterEventId: PolicyLifecycleEventSchema.shape.eventId.optional(),
    })
    .strict()
    .superRefine((query, context) => {
      if (
        (query.afterTimestamp === undefined) !==
        (query.afterEventId === undefined)
      ) {
        context.addIssue({
          code: "custom",
          path: ["afterTimestamp"],
          message: "Both event cursor fields must be supplied together.",
        });
      }
    })
    .transform(({ limit, afterTimestamp, afterEventId }) => ({
      limit: limit === undefined ? 50 : Number(limit),
      ...(afterTimestamp === undefined || afterEventId === undefined
        ? {}
        : {
            afterCursor: { timestamp: afterTimestamp, eventId: afterEventId },
          }),
    }))
    .pipe(
      z
        .object({
          limit: z.number().int().min(1).max(100),
          afterCursor: PolicyEventCursorSchema.optional(),
        })
        .strict(),
    );
  const PolicyListQuerySchema = z
    .object({
      limit: z
        .string()
        .regex(/^[1-9][0-9]*$/)
        .optional(),
      afterPolicyId: z
        .string()
        .min(1)
        .max(128)
        .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/)
        .optional(),
    })
    .strict()
    .transform(({ limit, afterPolicyId }) => ({
      limit: limit === undefined ? 50 : Number(limit),
      ...(afterPolicyId === undefined ? {} : { afterPolicyId }),
    }))
    .pipe(
      z
        .object({
          limit: z.number().int().min(1).max(100),
          afterPolicyId: z
            .string()
            .min(1)
            .max(128)
            .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/)
            .optional(),
        })
        .strict(),
    );
  const PolicySummaryListResponseSchema = z
    .object({
      tenantId: z
        .string()
        .min(1)
        .max(128)
        .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/),
      ...PolicySummaryPageSchema.shape,
    })
    .strict()
    .superRefine((page, context) => {
      if (page.items.some((summary) => summary.tenantId !== page.tenantId)) {
        context.addIssue({
          code: "custom",
          path: ["items"],
          message: "Policy summaries must belong to the requested tenant.",
        });
      }
    });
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

  app.register(async (scope) => {
    scope.removeContentTypeParser("application/json");
    scope.addContentTypeParser(
      "application/json",
      { parseAs: "buffer" },
      (_request, body, done) => done(null, body),
    );
    scope.post("/v1/tenants/:tenantId/policies", async (request, reply) => {
      const principal = await authenticate(request, reply);
      if (principal === undefined) return;
      const contentType = request.headers["content-type"]
        ?.split(";", 1)[0]
        ?.trim()
        .toLowerCase();
      if (contentType !== "application/json") {
        return reply.code(415).send({
          error: {
            code: "UNSUPPORTED_MEDIA_TYPE",
            message: "Content type must be application/json.",
          },
        });
      }
      const policyService = dependencies.policyManagementService;
      if (
        policyService === undefined ||
        policyService.createPolicyIdempotently === undefined
      ) {
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }

      const params = validateRequest(PolicyTenantParamsSchema, request.params);
      const actor = createPolicyActorContext(principal, params.tenantId);
      let rawKey: string;
      try {
        rawKey = idempotencyKeyHeader(request);
        fingerprintIdempotencyKey(rawKey);
      } catch (error) {
        if (error instanceof InvalidIdempotencyKeyError) {
          return reply.code(400).send({
            error: {
              code: "INVALID_IDEMPOTENCY_KEY",
              message: "A valid Idempotency-Key header is required.",
            },
          });
        }
        throw error;
      }
      const hmacKeyRing = dependencies.hmacKeyRing;
      const reservationWaitMilliseconds =
        dependencies.idempotencyReservationWaitMilliseconds;
      if (
        hmacKeyRing === undefined ||
        reservationWaitMilliseconds === undefined
      ) {
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }
      if (!Buffer.isBuffer(request.body)) {
        return reply.code(400).send({
          error: {
            code: "INVALID_REQUEST",
            message: "Request validation failed.",
          },
        });
      }
      const body = request.body;

      try {
        const result = await policyService.createPolicyIdempotently(
          actor,
          () => {
            const input = parsePolicyCreateJsonBytes(body);
            const canonicalRequest = canonicalizePolicyCreateCommand(input);
            const digest = generateRequestDigest(
              hmacKeyRing,
              canonicalRequest,
              "policy.create.v1",
            );
            return {
              input,
              canonicalRequest,
              keyFingerprint: fingerprintIdempotencyKey(rawKey),
              requestDigest: digest.digest,
              hmacKeyId: digest.keyId,
            };
          },
          (prepared, stored) =>
            hmacKeyRing.verifyDigest(
              {
                keyId: stored.hmacKeyId,
                digest: stored.requestDigest,
              },
              prepared.canonicalRequest,
              "policy.create.v1",
            ),
          reservationWaitMilliseconds,
        );
        const reference = {
          tenantId: params.tenantId,
          policyId: result.record.definition.policyId,
          versionNumber: 1,
        };
        const location =
          `/v1/tenants/${encodeURIComponent(params.tenantId)}` +
          `/policies/${encodeURIComponent(reference.policyId)}/versions/1`;

        if (result.outcome === "REPLAYED") {
          return reply
            .code(200)
            .header("Idempotency-Replayed", "true")
            .header("Location", location)
            .send({ reference });
        }

        const response = z
          .object({
            tenantId: PolicyTenantParamsSchema.shape.tenantId,
            policyId: z.string().min(1).max(128),
            versionNumber: z.literal(1),
            version: PolicyVersionRecordSchema,
            aggregateRevision: z.literal(1),
          })
          .strict()
          .safeParse({
            ...reference,
            version: result.record,
            aggregateRevision: 1,
          });
        if (
          !response.success ||
          response.data.version.definition.tenantId !== params.tenantId ||
          response.data.version.definition.policyId !== reference.policyId
        ) {
          request.log.error(
            { requestId: request.id },
            "Policy create response validation failed",
          );
          return reply.code(500).send({
            error: {
              code: "INTERNAL_ERROR",
              message: "An unexpected error occurred.",
            },
          });
        }
        return reply.code(201).header("Location", location).send(response.data);
      } catch (error) {
        if (
          error instanceof InvalidIdempotencyKeyError ||
          error instanceof DuplicateJsonPropertyError ||
          error instanceof InvalidPolicyJsonError ||
          error instanceof CanonicalizationError
        ) {
          return reply.code(400).send({
            error: {
              code:
                error instanceof InvalidIdempotencyKeyError
                  ? "INVALID_IDEMPOTENCY_KEY"
                  : "INVALID_REQUEST",
              message:
                error instanceof InvalidIdempotencyKeyError
                  ? "A valid Idempotency-Key header is required."
                  : "Request validation failed.",
            },
          });
        }
        if (error instanceof RequestBodyTooLargeError) {
          return reply.code(413).send({
            error: {
              code: "REQUEST_TOO_LARGE",
              message: "Request payload exceeds the API size limit.",
            },
          });
        }
        if (error instanceof PolicyIdempotencyReservationWaitTimeout) {
          return reply.code(409).send({
            error: {
              code: "IDEMPOTENCY_REQUEST_IN_PROGRESS",
              message: "A request with this idempotency key is in progress.",
            },
          });
        }
        if (
          error instanceof PolicyManagementError &&
          error.code === "IDEMPOTENCY_KEY_REUSED"
        ) {
          return reply.code(409).send({
            error: {
              code: "IDEMPOTENCY_KEY_REUSED",
              message:
                "The idempotency key was already used for a different request.",
            },
          });
        }
        if (error instanceof PolicyManagementError) {
          if (error.code === "INVALID_POLICY") {
            return reply.code(422).send({
              error: {
                code: "INVALID_POLICY",
                message: "Policy definition is invalid.",
              },
            });
          }
          if (
            error.code === "AUTHORIZATION_DENIED" ||
            error.code === "NOT_FOUND"
          ) {
            return reply.code(404).send({
              error: {
                code: "RESOURCE_NOT_FOUND",
                message: "Tenant or resource was not found.",
              },
            });
          }
          if (
            error.code === "INVALID_INPUT" ||
            error.code === "INVALID_CONTEXT"
          ) {
            return reply.code(400).send({
              error: {
                code: "INVALID_REQUEST",
                message: "Request validation failed.",
              },
            });
          }
          if (error.code === "CORRUPT_RECORD") {
            request.log.error(
              { requestId: request.id },
              "Policy create stored record validation failed",
            );
            return reply.code(500).send({
              error: {
                code: "INTERNAL_ERROR",
                message: "An unexpected error occurred.",
              },
            });
          }
          return reply.code(503).send({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Policy service is unavailable.",
            },
          });
        }
        if (
          error instanceof HmacDigestUnavailableError ||
          error instanceof PolicyPostgresUnavailable
        ) {
          return reply.code(503).send({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Policy service is unavailable.",
            },
          });
        }
        const errorName = error instanceof Error ? error.name : "UnknownError";
        request.log.error(
          { requestId: request.id, errorName },
          "Policy create request failed",
        );
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }
    });
  });

  app.get("/v1/tenants/:tenantId/policies", async (request, reply) => {
    const principal = await authenticate(request, reply);
    if (principal === undefined) return;
    if (dependencies.policyManagementService === undefined) {
      return reply.code(503).send({
        error: {
          code: "SERVICE_UNAVAILABLE",
          message: "Policy service is unavailable.",
        },
      });
    }

    const params = validateRequest(PolicyTenantParamsSchema, request.params);
    const query = validateRequest(PolicyListQuerySchema, request.query);
    const actor = createPolicyActorContext(principal, params.tenantId);

    try {
      const page =
        await dependencies.policyManagementService.listPolicySummaries(
          actor,
          query.afterPolicyId,
          query.limit,
        );
      const validatedPage = PolicySummaryPageSchema.safeParse(page);
      if (!validatedPage.success) {
        request.log.error(
          { requestId: request.id },
          "Policy summary page validation failed",
        );
        return reply.code(500).send({
          error: {
            code: "INTERNAL_ERROR",
            message: "An unexpected error occurred.",
          },
        });
      }
      const response = PolicySummaryListResponseSchema.safeParse({
        tenantId: params.tenantId,
        ...validatedPage.data,
      });
      if (!response.success) {
        request.log.error(
          { requestId: request.id },
          "Policy summary response validation failed",
        );
        return reply.code(500).send({
          error: {
            code: "INTERNAL_ERROR",
            message: "An unexpected error occurred.",
          },
        });
      }
      return reply.send(response.data);
    } catch (error) {
      if (error instanceof PolicyManagementError) {
        if (
          error.code === "AUTHORIZATION_DENIED" ||
          error.code === "NOT_FOUND"
        ) {
          return reply.code(404).send({
            error: {
              code: "RESOURCE_NOT_FOUND",
              message: "Tenant or resource was not found.",
            },
          });
        }
        if (
          error.code === "AUTHORIZATION_UNAVAILABLE" ||
          error.code === "INVALID_CONTEXT"
        ) {
          return reply.code(503).send({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Policy service is unavailable.",
            },
          });
        }
        if (error.code === "INVALID_INPUT") {
          return reply.code(400).send({
            error: {
              code: "INVALID_REQUEST",
              message: "Request validation failed.",
            },
          });
        }
      }
      if (error instanceof PolicyPostgresUnavailable) {
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }
      throw error;
    }
  });

  app.get(
    "/v1/tenants/:tenantId/policies/:policyId",
    async (request, reply) => {
      const principal = await authenticate(request, reply);
      if (principal === undefined) return;
      if (dependencies.policyManagementService === undefined) {
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }

      const params = validateRequest(PolicyDetailParamsSchema, request.params);
      validateRequest(PolicyDetailQuerySchema, request.query);
      const actor = createPolicyActorContext(principal, params.tenantId);

      try {
        const summary =
          await dependencies.policyManagementService.getPolicySummary(
            actor,
            params.policyId,
          );
        const response = PolicySummarySchema.safeParse(summary);
        if (
          !response.success ||
          response.data.tenantId !== params.tenantId ||
          response.data.policyId !== params.policyId
        ) {
          request.log.error(
            { requestId: request.id },
            "Policy summary response validation failed",
          );
          return reply.code(500).send({
            error: {
              code: "INTERNAL_ERROR",
              message: "An unexpected error occurred.",
            },
          });
        }
        return reply.send(response.data);
      } catch (error) {
        if (error instanceof PolicyManagementError) {
          if (
            error.code === "AUTHORIZATION_DENIED" ||
            error.code === "NOT_FOUND"
          ) {
            return reply.code(404).send({
              error: {
                code: "RESOURCE_NOT_FOUND",
                message: "Tenant or resource was not found.",
              },
            });
          }
          if (
            error.code === "AUTHORIZATION_UNAVAILABLE" ||
            error.code === "INVALID_CONTEXT"
          ) {
            return reply.code(503).send({
              error: {
                code: "SERVICE_UNAVAILABLE",
                message: "Policy service is unavailable.",
              },
            });
          }
          if (error.code === "INVALID_INPUT") {
            return reply.code(400).send({
              error: {
                code: "INVALID_REQUEST",
                message: "Request validation failed.",
              },
            });
          }
        }
        if (error instanceof PolicyPostgresUnavailable) {
          return reply.code(503).send({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Policy service is unavailable.",
            },
          });
        }
        throw error;
      }
    },
  );

  app.get(
    "/v1/tenants/:tenantId/policies/:policyId/versions",
    async (request, reply) => {
      const principal = await authenticate(request, reply);
      if (principal === undefined) return;
      if (dependencies.policyManagementService === undefined) {
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }

      const params = validateRequest(PolicyDetailParamsSchema, request.params);
      const query = validateRequest(
        PolicyVersionListQuerySchema,
        request.query,
      );
      const actor = createPolicyActorContext(principal, params.tenantId);

      try {
        const page = await dependencies.policyManagementService.listVersionPage(
          actor,
          params.policyId,
          query.afterVersionNumber,
          query.limit,
        );
        const validatedPage = PolicyVersionPageSchema.safeParse(page);
        if (!validatedPage.success) {
          request.log.error(
            { requestId: request.id },
            "Policy version page validation failed",
          );
          return reply.code(500).send({
            error: {
              code: "INTERNAL_ERROR",
              message: "An unexpected error occurred.",
            },
          });
        }
        const response = z
          .object({
            tenantId: PolicyTenantParamsSchema.shape.tenantId,
            policyId: PolicyDetailParamsSchema.shape.policyId,
            ...PolicyVersionPageSchema.shape,
          })
          .strict()
          .superRefine((result, context) => {
            if (
              result.items.some(
                (record) =>
                  record.definition.tenantId !== result.tenantId ||
                  record.definition.policyId !== result.policyId ||
                  (query.afterVersionNumber !== undefined &&
                    record.lifecycle.versionNumber <= query.afterVersionNumber),
              )
            ) {
              context.addIssue({
                code: "custom",
                path: ["items"],
                message: "Policy versions must match the requested scope.",
              });
            }
          })
          .safeParse({
            tenantId: params.tenantId,
            policyId: params.policyId,
            ...validatedPage.data,
          });
        if (!response.success) {
          request.log.error(
            { requestId: request.id },
            "Policy version response validation failed",
          );
          return reply.code(500).send({
            error: {
              code: "INTERNAL_ERROR",
              message: "An unexpected error occurred.",
            },
          });
        }
        return reply.send(response.data);
      } catch (error) {
        if (error instanceof PolicyManagementError) {
          if (
            error.code === "AUTHORIZATION_DENIED" ||
            error.code === "NOT_FOUND"
          ) {
            return reply.code(404).send({
              error: {
                code: "RESOURCE_NOT_FOUND",
                message: "Tenant or resource was not found.",
              },
            });
          }
          if (
            error.code === "AUTHORIZATION_UNAVAILABLE" ||
            error.code === "INVALID_CONTEXT"
          ) {
            return reply.code(503).send({
              error: {
                code: "SERVICE_UNAVAILABLE",
                message: "Policy service is unavailable.",
              },
            });
          }
          if (error.code === "INVALID_INPUT") {
            return reply.code(400).send({
              error: {
                code: "INVALID_REQUEST",
                message: "Request validation failed.",
              },
            });
          }
        }
        if (error instanceof PolicyPostgresUnavailable) {
          return reply.code(503).send({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Policy service is unavailable.",
            },
          });
        }
        throw error;
      }
    },
  );

  app.get(
    "/v1/tenants/:tenantId/policies/:policyId/versions/:versionNumber",
    async (request, reply) => {
      const principal = await authenticate(request, reply);
      if (principal === undefined) return;
      if (dependencies.policyManagementService === undefined) {
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }

      const params = validateRequest(
        PolicyVersionDetailParamsSchema,
        request.params,
      );
      validateRequest(PolicyDetailQuerySchema, request.query);
      const actor = createPolicyActorContext(principal, params.tenantId);

      try {
        const record = await dependencies.policyManagementService.getVersion(
          actor,
          params.policyId,
          params.versionNumber,
        );
        const response = PolicyVersionRecordSchema.safeParse(record);
        if (
          !response.success ||
          response.data.definition.tenantId !== params.tenantId ||
          response.data.definition.policyId !== params.policyId ||
          response.data.lifecycle.versionNumber !== params.versionNumber
        ) {
          request.log.error(
            { requestId: request.id },
            "Policy version response validation failed",
          );
          return reply.code(500).send({
            error: {
              code: "INTERNAL_ERROR",
              message: "An unexpected error occurred.",
            },
          });
        }
        return reply.send(response.data);
      } catch (error) {
        if (error instanceof PolicyManagementError) {
          if (
            error.code === "AUTHORIZATION_DENIED" ||
            error.code === "NOT_FOUND"
          ) {
            return reply.code(404).send({
              error: {
                code: "RESOURCE_NOT_FOUND",
                message: "Tenant or resource was not found.",
              },
            });
          }
          if (
            error.code === "AUTHORIZATION_UNAVAILABLE" ||
            error.code === "INVALID_CONTEXT"
          ) {
            return reply.code(503).send({
              error: {
                code: "SERVICE_UNAVAILABLE",
                message: "Policy service is unavailable.",
              },
            });
          }
          if (error.code === "INVALID_INPUT") {
            return reply.code(400).send({
              error: {
                code: "INVALID_REQUEST",
                message: "Request validation failed.",
              },
            });
          }
        }
        if (error instanceof PolicyPostgresUnavailable) {
          return reply.code(503).send({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Policy service is unavailable.",
            },
          });
        }
        throw error;
      }
    },
  );

  app.get(
    "/v1/tenants/:tenantId/policies/:policyId/events",
    async (request, reply) => {
      const principal = await authenticate(request, reply);
      if (principal === undefined) return;
      if (dependencies.policyManagementService === undefined) {
        return reply.code(503).send({
          error: {
            code: "SERVICE_UNAVAILABLE",
            message: "Policy service is unavailable.",
          },
        });
      }

      const params = validateRequest(PolicyDetailParamsSchema, request.params);
      const query = validateRequest(PolicyEventListQuerySchema, request.query);
      const actor = createPolicyActorContext(principal, params.tenantId);

      try {
        const page = await dependencies.policyManagementService.listEventPage(
          actor,
          params.policyId,
          query.afterCursor,
          query.limit,
        );
        const validatedPage = PolicyEventPageSchema.safeParse(page);
        if (!validatedPage.success) {
          request.log.error(
            { requestId: request.id },
            "Policy event page validation failed",
          );
          return reply.code(500).send({
            error: {
              code: "INTERNAL_ERROR",
              message: "An unexpected error occurred.",
            },
          });
        }
        const response = z
          .object({
            tenantId: PolicyTenantParamsSchema.shape.tenantId,
            policyId: PolicyDetailParamsSchema.shape.policyId,
            ...PolicyEventPageSchema.shape,
          })
          .strict()
          .superRefine((result, context) => {
            if (
              result.items.some(
                (event) =>
                  event.tenantId !== result.tenantId ||
                  event.policyId !== result.policyId,
              )
            ) {
              context.addIssue({
                code: "custom",
                path: ["items"],
                message: "Policy events must match the requested scope.",
              });
            }
          })
          .safeParse({
            tenantId: params.tenantId,
            policyId: params.policyId,
            ...validatedPage.data,
          });
        if (!response.success) {
          request.log.error(
            { requestId: request.id },
            "Policy event response validation failed",
          );
          return reply.code(500).send({
            error: {
              code: "INTERNAL_ERROR",
              message: "An unexpected error occurred.",
            },
          });
        }
        return reply.send(response.data);
      } catch (error) {
        if (error instanceof PolicyManagementError) {
          if (
            error.code === "AUTHORIZATION_DENIED" ||
            error.code === "NOT_FOUND"
          ) {
            return reply.code(404).send({
              error: {
                code: "RESOURCE_NOT_FOUND",
                message: "Tenant or resource was not found.",
              },
            });
          }
          if (
            error.code === "AUTHORIZATION_UNAVAILABLE" ||
            error.code === "INVALID_CONTEXT"
          ) {
            return reply.code(503).send({
              error: {
                code: "SERVICE_UNAVAILABLE",
                message: "Policy service is unavailable.",
              },
            });
          }
          if (error.code === "INVALID_INPUT") {
            return reply.code(400).send({
              error: {
                code: "INVALID_REQUEST",
                message: "Request validation failed.",
              },
            });
          }
        }
        if (error instanceof PolicyPostgresUnavailable) {
          return reply.code(503).send({
            error: {
              code: "SERVICE_UNAVAILABLE",
              message: "Policy service is unavailable.",
            },
          });
        }
        throw error;
      }
    },
  );

  app.post("/v1/tenants", async (request, reply) => {
    if ((await authenticate(request, reply)) === undefined) return;
    return reply.code(403).send({
      error: {
        code: "TENANT_CREATION_DISABLED",
        message: "Tenant creation is disabled.",
      },
    });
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
    if (
      error instanceof Error &&
      (error as Error & { code?: string }).code ===
        "FST_ERR_CTP_INVALID_MEDIA_TYPE"
    ) {
      return reply.code(415).send({
        error: {
          code: "UNSUPPORTED_MEDIA_TYPE",
          message: "Content type must be application/json.",
        },
      });
    }
    if (
      error instanceof Error &&
      (error as Error & { code?: string }).code === "FST_ERR_CTP_BODY_TOO_LARGE"
    ) {
      return reply.code(413).send({
        error: {
          code: "PAYLOAD_TOO_LARGE",
          message: "Request payload exceeds the API size limit.",
        },
      });
    }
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
