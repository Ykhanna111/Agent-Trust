import { z } from "zod";

const IdentifierSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/);

const LabelSchema = z.string().min(1).max(256);
const NonEmptySelectorSchema = z.array(LabelSchema).min(1).max(256);

export const PolicyEffectSchema = z.enum(["ALLOW", "DENY", "REQUIRE_APPROVAL"]);

export const PolicyStatusSchema = z.enum(["draft", "active", "disabled"]);

export const PolicySelectorsSchema = z
  .object({
    agentIds: NonEmptySelectorSchema.optional(),
    toolNames: NonEmptySelectorSchema.optional(),
    operations: NonEmptySelectorSchema.optional(),
    resourceTypes: NonEmptySelectorSchema.optional(),
    resourceIds: NonEmptySelectorSchema.optional(),
    environments: NonEmptySelectorSchema.optional(),
  })
  .strict();

export const PolicyRuleSchema = z
  .object({
    ruleId: IdentifierSchema,
    effect: PolicyEffectSchema,
    priority: z.number().int().min(0).max(1_000_000),
    match: PolicySelectorsSchema,
  })
  .strict();

const PolicyDefinitionObjectSchema = z
  .object({
    schemaVersion: z.literal("1"),
    policyId: IdentifierSchema,
    policyVersion: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[A-Za-z0-9][A-Za-z0-9._+-]*$/),
    tenantId: IdentifierSchema,
    name: LabelSchema,
    description: z.string().max(2_000).optional(),
    rules: z.array(PolicyRuleSchema).max(1_000),
  })
  .strict();

function validatePolicyRules(
  policy: { rules: PolicyRule[] },
  context: z.RefinementCtx,
): void {
  const seenRuleIds = new Set<string>();

  policy.rules.forEach((rule, index) => {
    if (seenRuleIds.has(rule.ruleId)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "ruleId"],
        message: "Rule IDs must be unique within a policy.",
      });
    }

    seenRuleIds.add(rule.ruleId);

    if (rule.effect === "ALLOW") {
      for (const selector of ["agentIds", "toolNames", "operations"] as const) {
        if (rule.match[selector] === undefined) {
          context.addIssue({
            code: "custom",
            path: ["rules", index, "match", selector],
            message: "ALLOW rules must restrict this selector.",
          });
        }
      }
    }
  });
}

export const PolicyDefinitionSchema =
  PolicyDefinitionObjectSchema.superRefine(validatePolicyRules);

export const PolicyDocumentSchema = PolicyDefinitionObjectSchema.extend({
  status: PolicyStatusSchema,
})
  .strict()
  .superRefine(validatePolicyRules);

export const AgentActionRequestSchema = z
  .object({
    requestId: IdentifierSchema,
    tenantId: IdentifierSchema,
    agentId: IdentifierSchema,
    toolName: LabelSchema,
    operation: LabelSchema,
    resource: z
      .object({
        type: LabelSchema.optional(),
        id: LabelSchema.optional(),
      })
      .strict()
      .optional(),
    environment: LabelSchema,
    actionDigest: z.string().min(1).max(512),
  })
  .strict();

export const DecisionEffectSchema = z.enum([
  "ALLOW",
  "DENY",
  "REQUIRE_APPROVAL",
]);

export const DecisionReasonCodeSchema = z.enum([
  "ALLOW_RULE_MATCHED",
  "DENY_RULE_MATCHED",
  "APPROVAL_RULE_MATCHED",
  "NO_ALLOW_RULE_MATCHED",
  "POLICY_NOT_ACTIVE",
  "POLICY_TENANT_MISMATCH",
]);

export const DecisionExplanationSchema = z
  .object({
    strategy: z.enum([
      "DENY_OVERRIDES",
      "APPROVAL_OVERRIDES_ALLOW",
      "ALLOW_RULE",
      "DEFAULT_DENY",
      "INACTIVE_POLICY",
      "TENANT_MISMATCH",
    ]),
    selectedRuleId: IdentifierSchema.optional(),
    matchedRuleCount: z.number().int().min(0),
  })
  .strict();

export const PolicyDecisionSchema = z
  .object({
    effect: DecisionEffectSchema,
    reasonCode: DecisionReasonCodeSchema,
    policyId: IdentifierSchema,
    policyVersion: z
      .string()
      .min(1)
      .max(64)
      .regex(/^[A-Za-z0-9][A-Za-z0-9._+-]*$/),
    requestId: IdentifierSchema,
    tenantId: IdentifierSchema,
    agentId: IdentifierSchema,
    actionDigest: z.string().min(1).max(512),
    matchedRuleIds: z.array(IdentifierSchema),
    explanation: DecisionExplanationSchema,
  })
  .strict();

export type PolicyEffect = z.infer<typeof PolicyEffectSchema>;
export type PolicyStatus = z.infer<typeof PolicyStatusSchema>;
export type PolicySelectors = z.infer<typeof PolicySelectorsSchema>;
export type PolicyRule = z.infer<typeof PolicyRuleSchema>;
export type PolicyDefinition = z.infer<typeof PolicyDefinitionSchema>;
export type PolicyDocument = z.infer<typeof PolicyDocumentSchema>;
export type AgentActionRequest = z.infer<typeof AgentActionRequestSchema>;
export type DecisionEffect = z.infer<typeof DecisionEffectSchema>;
export type DecisionReasonCode = z.infer<typeof DecisionReasonCodeSchema>;
export type DecisionExplanation = z.infer<typeof DecisionExplanationSchema>;
export type PolicyDecision = z.infer<typeof PolicyDecisionSchema>;
