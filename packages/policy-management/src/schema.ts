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

export const PolicyVersionPageSchema = z
  .object({
    items: z.array(PolicyVersionRecordSchema).max(100),
    nextAfterVersionNumber: z
      .number()
      .int()
      .min(1)
      .max(2_147_483_647)
      .nullable(),
  })
  .strict()
  .superRefine((page, context) => {
    if (page.items.length === 0 && page.nextAfterVersionNumber !== null) {
      context.addIssue({
        code: "custom",
        path: ["nextAfterVersionNumber"],
        message: "An empty page cannot have a next cursor.",
      });
    }
    if (
      page.nextAfterVersionNumber !== null &&
      page.items.at(-1)?.lifecycle.versionNumber !== page.nextAfterVersionNumber
    ) {
      context.addIssue({
        code: "custom",
        path: ["nextAfterVersionNumber"],
        message: "The next cursor must identify the last returned version.",
      });
    }
    if (
      page.items.some(
        (record, index) =>
          index > 0 &&
          record.lifecycle.versionNumber <=
            page.items[index - 1]!.lifecycle.versionNumber,
      )
    ) {
      context.addIssue({
        code: "custom",
        path: ["items"],
        message: "Policy versions must be ordered by ascending version number.",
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

export const PolicySummarySchema = z
  .object({
    tenantId: IdentifierSchema,
    policyId: IdentifierSchema,
    aggregateRevision: z.number().int().min(1).max(2_147_483_647),
    latestVersionNumber: z.number().int().min(1).max(2_147_483_647),
    activeVersionNumber: z.number().int().min(1).max(2_147_483_647).nullable(),
  })
  .strict();

export const PolicySummaryPageSchema = z
  .object({
    items: z.array(PolicySummarySchema).max(100),
    nextAfterPolicyId: IdentifierSchema.nullable(),
  })
  .strict()
  .superRefine((page, context) => {
    if (page.items.length === 0 && page.nextAfterPolicyId !== null) {
      context.addIssue({
        code: "custom",
        path: ["nextAfterPolicyId"],
        message: "An empty page cannot have a next cursor.",
      });
    }
    if (
      page.nextAfterPolicyId !== null &&
      page.items.at(-1)?.policyId !== page.nextAfterPolicyId
    ) {
      context.addIssue({
        code: "custom",
        path: ["nextAfterPolicyId"],
        message: "The next cursor must identify the last returned item.",
      });
    }
  });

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

export const PolicyEventCursorSchema = z
  .object({
    timestamp: TimestampSchema,
    eventId: IdentifierSchema,
  })
  .strict();

export const PolicyEventPageSchema = z
  .object({
    items: z.array(PolicyLifecycleEventSchema).max(100),
    nextCursor: PolicyEventCursorSchema.nullable(),
  })
  .strict()
  .superRefine((page, context) => {
    if (page.items.length === 0 && page.nextCursor !== null) {
      context.addIssue({
        code: "custom",
        path: ["nextCursor"],
        message: "An empty page cannot have a next cursor.",
      });
    }
    if (
      page.nextCursor !== null &&
      (page.items.at(-1)?.timestamp !== page.nextCursor.timestamp ||
        page.items.at(-1)?.eventId !== page.nextCursor.eventId)
    ) {
      context.addIssue({
        code: "custom",
        path: ["nextCursor"],
        message: "The next cursor must identify the last returned event.",
      });
    }
  });

export type PolicyLifecycleState = z.infer<typeof PolicyLifecycleStateSchema>;
export type PolicyPermission = z.infer<typeof PolicyPermissionSchema>;
export type PolicyLifecycleReason = z.infer<typeof PolicyLifecycleReasonSchema>;
export type PolicyActionInput = z.infer<typeof PolicyActionInputSchema>;
export type PolicyLifecycleMetadata = z.infer<
  typeof PolicyLifecycleMetadataSchema
>;
export type PolicyVersionRecord = z.infer<typeof PolicyVersionRecordSchema>;
export type PolicyVersionPage = z.infer<typeof PolicyVersionPageSchema>;
export type PolicyActorContext = z.infer<typeof PolicyActorContextSchema>;
export type PolicyTarget = z.infer<typeof PolicyTargetSchema>;
export type PolicySummary = z.infer<typeof PolicySummarySchema>;
export type PolicySummaryPage = z.infer<typeof PolicySummaryPageSchema>;
export type PolicyLifecycleAction = z.infer<typeof PolicyLifecycleActionSchema>;
export type PolicyLifecycleEventReason = z.infer<
  typeof PolicyLifecycleEventReasonSchema
>;
export type PolicyLifecycleEvent = z.infer<typeof PolicyLifecycleEventSchema>;
export type PolicyEventCursor = z.infer<typeof PolicyEventCursorSchema>;
export type PolicyEventPage = z.infer<typeof PolicyEventPageSchema>;
