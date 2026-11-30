import { z } from "zod";
import {
  PolicyDefinitionSchema,
  PolicyRuleSchema,
} from "@agenttrust/policy-engine";

const IdentifierSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/);

const TimestampSchema = z.iso.datetime({ offset: true });

export const PolicyLifecycleStateSchema = z.enum([
  "draft",
  "active",
  "superseded",
  "disabled",
]);

export const PolicyPermissionSchema = z.enum([
  "policy:create",
  "policy:read",
  "policy:edit",
  "policy:publish",
  "policy:disable",
  "policy:rollback",
]);

export const PolicyLifecycleReasonSchema = z.enum([
  "ADMINISTRATIVE_REQUEST",
  "POLICY_REPLACED",
  "SECURITY_CONCERN",
  "ROLLBACK",
]);

export const PolicyActionInputSchema = z
  .object({
    name: z.string().min(1).max(256),
    description: z.string().max(2_000).optional(),
    rules: z.array(PolicyRuleSchema).max(1_000),
  })
  .strict();

export const PolicyLifecycleMetadataSchema = z
  .object({
    state: PolicyLifecycleStateSchema,
    versionNumber: z.number().int().min(1).max(2_147_483_647),
    revision: z.number().int().min(1).max(2_147_483_647),
    createdBy: IdentifierSchema,
    lastModifiedBy: IdentifierSchema,
    createdAt: TimestampSchema,
    lastModifiedAt: TimestampSchema,
    publishedAt: TimestampSchema.optional(),
    supersededAt: TimestampSchema.optional(),
    disabledAt: TimestampSchema.optional(),
    publicationReason: PolicyLifecycleReasonSchema.optional(),
    disableReason: PolicyLifecycleReasonSchema.optional(),
    previousActiveVersion: z
      .number()
      .int()
      .min(1)
      .max(2_147_483_647)
      .optional(),
    supersededByVersion: z.number().int().min(1).max(2_147_483_647).optional(),
    derivedFromVersion: z.number().int().min(1).max(2_147_483_647).optional(),
  })
  .strict()
  .superRefine((metadata, context) => {
    if (metadata.state === "draft") {
      if (
        metadata.publishedAt !== undefined ||
        metadata.supersededAt !== undefined ||
        metadata.disabledAt !== undefined ||
        metadata.disableReason !== undefined ||
        metadata.supersededByVersion !== undefined
      ) {
        context.addIssue({
          code: "custom",
          message:
            "Draft lifecycle metadata cannot contain terminal timestamps.",
        });
      }
    }

    if (
      (metadata.state === "active" || metadata.state === "superseded") &&
      metadata.publishedAt === undefined
    ) {
      context.addIssue({
        code: "custom",
        path: ["publishedAt"],
        message: "Published lifecycle states require a publication timestamp.",
      });
    }

    if (
      metadata.state === "superseded" &&
      (metadata.supersededAt === undefined ||
        metadata.supersededByVersion === undefined)
    ) {
      context.addIssue({
        code: "custom",
        message: "Superseded versions require supersession metadata.",
      });
    }

    if (
      metadata.state === "disabled" &&
      (metadata.publishedAt === undefined ||
        metadata.disabledAt === undefined ||
        metadata.disableReason === undefined)
    ) {
      context.addIssue({
        code: "custom",
        message: "Disabled versions require publication and disable metadata.",
      });
    }
  });

export const PolicyVersionRecordSchema = z
  .object({
    definition: PolicyDefinitionSchema,
    lifecycle: PolicyLifecycleMetadataSchema,
  })
  .strict()
  .superRefine((record, context) => {
    if (
      record.definition.policyVersion !== String(record.lifecycle.versionNumber)
    ) {
      context.addIssue({
        code: "custom",
        path: ["definition", "policyVersion"],
        message: "Definition version must match lifecycle version number.",
      });
    }
  });

export const PolicyActorContextSchema = z
  .object({
    actorId: IdentifierSchema,
    tenantId: IdentifierSchema,
  })
  .strict();

export const PolicyTargetSchema = z
  .object({
    policyId: IdentifierSchema,
    versionNumber: z.number().int().min(1).max(2_147_483_647).optional(),
  })
  .strict();

export const PolicyAuthorizationFailureSchema = z
  .object({
    action: PolicyPermissionSchema,
    tenantId: IdentifierSchema,
    policyId: IdentifierSchema.optional(),
  })
  .strict();

export const PolicyLifecycleActionSchema = z.enum([
  "POLICY_CREATED",
  "DRAFT_MODIFIED",
  "VERSION_CREATED",
  "POLICY_PUBLISHED",
  "VERSION_ACTIVATED",
  "VERSION_SUPERSEDED",
  "POLICY_DISABLED",
  "ROLLBACK_DRAFT_CREATED",
  "AUTHORIZATION_FAILED",
]);

export const PolicyLifecycleEventReasonSchema = z.enum([
  "CREATED",
  "DRAFT_UPDATED",
  "VERSION_CREATED",
  "PUBLISHED",
  "ACTIVATED",
  "SUPERSEDED",
  "DISABLED",
  "ROLLBACK_DRAFT_CREATED",
  "AUTHORIZATION_DENIED",
  "AUTHORIZATION_UNAVAILABLE",
]);

export const PolicyLifecycleEventSchema = z
  .object({
    eventId: IdentifierSchema,
    tenantId: IdentifierSchema,
    policyId: IdentifierSchema,
    versionNumber: z.number().int().min(1).max(2_147_483_647),
    actorId: IdentifierSchema,
    action: PolicyLifecycleActionSchema,
    timestamp: TimestampSchema,
    outcome: z.enum(["SUCCEEDED", "DENIED", "FAILED"]),
    revision: z.number().int().min(1).max(2_147_483_647).optional(),
    aggregateRevision: z.number().int().min(1).max(2_147_483_647).optional(),
    relatedVersionNumber: z.number().int().min(1).max(2_147_483_647).optional(),
    reasonCode: PolicyLifecycleEventReasonSchema,
  })
  .strict();

export type PolicyLifecycleState = z.infer<typeof PolicyLifecycleStateSchema>;
export type PolicyPermission = z.infer<typeof PolicyPermissionSchema>;
export type PolicyLifecycleReason = z.infer<typeof PolicyLifecycleReasonSchema>;
export type PolicyActionInput = z.infer<typeof PolicyActionInputSchema>;
export type PolicyLifecycleMetadata = z.infer<
  typeof PolicyLifecycleMetadataSchema
>;
export type PolicyVersionRecord = z.infer<typeof PolicyVersionRecordSchema>;
export type PolicyActorContext = z.infer<typeof PolicyActorContextSchema>;
export type PolicyTarget = z.infer<typeof PolicyTargetSchema>;
export type PolicyLifecycleAction = z.infer<typeof PolicyLifecycleActionSchema>;
export type PolicyLifecycleEventReason = z.infer<
  typeof PolicyLifecycleEventReasonSchema
>;
export type PolicyLifecycleEvent = z.infer<typeof PolicyLifecycleEventSchema>;
