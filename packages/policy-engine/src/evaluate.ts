import { PolicyEvaluationError } from "./errors.js";
import {
  AgentActionRequestSchema,
  PolicyDecisionSchema,
  PolicyDocumentSchema,
  type AgentActionRequest,
  type DecisionEffect,
  type DecisionExplanation,
  type DecisionReasonCode,
  type PolicyDocument,
  type PolicyDecision,
  type PolicyEffect,
  type PolicyRule,
} from "./schema.js";

type RuleMatch = {
  effect: PolicyEffect;
  priority: number;
  ruleId: string;
};

function matchesSelector(
  selector: string[] | undefined,
  attribute: string | undefined,
): boolean {
  return (
    selector === undefined ||
    (attribute !== undefined && selector.includes(attribute))
  );
}

function matchesRule(rule: PolicyRule, request: AgentActionRequest): boolean {
  const { match } = rule;

  return (
    matchesSelector(match.agentIds, request.agentId) &&
    matchesSelector(match.toolNames, request.toolName) &&
    matchesSelector(match.operations, request.operation) &&
    matchesSelector(match.resourceTypes, request.resource?.type) &&
    matchesSelector(match.resourceIds, request.resource?.id) &&
    matchesSelector(match.environments, request.environment)
  );
}

function selectRepresentative(rules: RuleMatch[]): RuleMatch {
  return rules.reduce((selected, candidate) => {
    if (candidate.priority > selected.priority) {
      return candidate;
    }

    if (
      candidate.priority === selected.priority &&
      candidate.ruleId < selected.ruleId
    ) {
      return candidate;
    }

    return selected;
  });
}

function createDecision(
  policy: PolicyDocument,
  request: AgentActionRequest,
  effect: DecisionEffect,
  reasonCode: DecisionReasonCode,
  strategy: DecisionExplanation["strategy"],
  matchedRuleIds: string[],
  selectedRuleId?: string,
): PolicyDecision {
  return PolicyDecisionSchema.parse({
    effect,
    reasonCode,
    policyId: policy.policyId,
    policyVersion: policy.policyVersion,
    requestId: request.requestId,
    tenantId: request.tenantId,
    agentId: request.agentId,
    actionDigest: request.actionDigest,
    matchedRuleIds,
    explanation: {
      strategy,
      ...(selectedRuleId === undefined ? {} : { selectedRuleId }),
      matchedRuleCount: matchedRuleIds.length,
    },
  });
}

/**
 * Evaluate a request against a complete, validated policy document.
 *
 * This function has no external state or side effects. A returned decision is
 * not an execution authorization token or cryptographic capability.
 */
export function evaluatePolicy(
  policyInput: unknown,
  requestInput: unknown,
): PolicyDecision {
  const policyResult = PolicyDocumentSchema.safeParse(policyInput);
  if (!policyResult.success) {
    throw new PolicyEvaluationError("INVALID_POLICY");
  }

  const requestResult = AgentActionRequestSchema.safeParse(requestInput);
  if (!requestResult.success) {
    throw new PolicyEvaluationError("INVALID_REQUEST");
  }

  const policy = policyResult.data;
  const request = requestResult.data;

  if (policy.status !== "active") {
    return createDecision(
      policy,
      request,
      "DENY",
      "POLICY_NOT_ACTIVE",
      "INACTIVE_POLICY",
      [],
    );
  }

  if (policy.tenantId !== request.tenantId) {
    return createDecision(
      policy,
      request,
      "DENY",
      "POLICY_TENANT_MISMATCH",
      "TENANT_MISMATCH",
      [],
    );
  }

  const matchedRules = policy.rules
    .filter((rule) => matchesRule(rule, request))
    .map((rule): RuleMatch => ({
      effect: rule.effect,
      priority: rule.priority,
      ruleId: rule.ruleId,
    }));
  const matchedRuleIds = matchedRules.map((rule) => rule.ruleId).sort();

  const denyRules = matchedRules.filter((rule) => rule.effect === "DENY");
  if (denyRules.length > 0) {
    const selected = selectRepresentative(denyRules);
    return createDecision(
      policy,
      request,
      "DENY",
      "DENY_RULE_MATCHED",
      "DENY_OVERRIDES",
      matchedRuleIds,
      selected.ruleId,
    );
  }

  const approvalRules = matchedRules.filter(
    (rule) => rule.effect === "REQUIRE_APPROVAL",
  );
  if (approvalRules.length > 0) {
    const selected = selectRepresentative(approvalRules);
    return createDecision(
      policy,
      request,
      "REQUIRE_APPROVAL",
      "APPROVAL_RULE_MATCHED",
      "APPROVAL_OVERRIDES_ALLOW",
      matchedRuleIds,
      selected.ruleId,
    );
  }

  const allowRules = matchedRules.filter((rule) => rule.effect === "ALLOW");
  if (allowRules.length > 0) {
    const selected = selectRepresentative(allowRules);
    return createDecision(
      policy,
      request,
      "ALLOW",
      "ALLOW_RULE_MATCHED",
      "ALLOW_RULE",
      matchedRuleIds,
      selected.ruleId,
    );
  }

  return createDecision(
    policy,
    request,
    "DENY",
    "NO_ALLOW_RULE_MATCHED",
    "DEFAULT_DENY",
    matchedRuleIds,
  );
}
