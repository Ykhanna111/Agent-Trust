import { describe, expect, it } from "vitest";
import {
  AgentActionRequestSchema,
  PolicyDocumentSchema,
  PolicyEvaluationError,
  evaluatePolicy,
  type AgentActionRequest,
  type PolicyDocument,
  type PolicyRule,
} from "./index.js";

const request: AgentActionRequest = {
  requestId: "request-001",
  tenantId: "tenant-a",
  agentId: "agent-a",
  toolName: "records",
  operation: "read",
  resource: { type: "record", id: "record-42" },
  environment: "production",
  actionDigest: "sha256:opaque-action-fingerprint",
};

function rule(
  ruleId: string,
  effect: PolicyRule["effect"],
  priority: number,
  match: PolicyRule["match"] = {
    agentIds: ["agent-a"],
    toolNames: ["records"],
    operations: ["read"],
  },
): PolicyRule {
  return { ruleId, effect, priority, match };
}

function policy(
  rules: PolicyRule[] = [rule("allow-record-read", "ALLOW", 10)],
  overrides: Partial<PolicyDocument> = {},
): PolicyDocument {
  return {
    schemaVersion: "1",
    policyId: "policy-main",
    policyVersion: "v1.2.3",
    tenantId: "tenant-a",
    name: "Records access",
    status: "active",
    rules,
    ...overrides,
  };
}

describe("policy document schema", () => {
  it("accepts a valid, versioned policy", () => {
    expect(PolicyDocumentSchema.safeParse(policy()).success).toBe(true);
  });

  it("rejects selector lists and rule sets above their documented bounds", () => {
    const tooManySelectors = rule("selector-limit", "DENY", 1, {
      agentIds: Array.from({ length: 257 }, (_, index) => `agent-${index}`),
    });
    const tooManyRules = Array.from({ length: 1_001 }, (_, index) =>
      rule(`deny-${index}`, "DENY", 1),
    );

    expect(() => evaluatePolicy(policy([tooManySelectors]), request)).toThrow(
      new PolicyEvaluationError("INVALID_POLICY"),
    );
    expect(() => evaluatePolicy(policy(tooManyRules), request)).toThrow(
      new PolicyEvaluationError("INVALID_POLICY"),
    );
  });

  it("rejects unknown policy and rule fields", () => {
    const invalid = {
      ...policy(),
      unrestricted: true,
      rules: [{ ...policy().rules[0], script: "allowEverything()" }],
    };

    expect(() => evaluatePolicy(invalid, request)).toThrow(
      new PolicyEvaluationError("INVALID_POLICY"),
    );
  });

  it("does not include malformed policy values in safe errors", () => {
    let thrown: unknown;

    try {
      evaluatePolicy(
        {
          ...policy(),
          privateNote: "private-policy-content",
        },
        request,
      );
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toBeInstanceOf(PolicyEvaluationError);
    expect((thrown as Error).message).toBe("Policy document is invalid.");
    expect((thrown as Error).message).not.toContain("private-policy-content");
  });

  it("rejects a missing policy version", () => {
    const invalid: Record<string, unknown> = { ...policy() };
    delete invalid.policyVersion;

    expect(() => evaluatePolicy(invalid, request)).toThrow(
      new PolicyEvaluationError("INVALID_POLICY"),
    );
  });

  it("rejects duplicate rule IDs", () => {
    const duplicated = rule("same-rule", "DENY", 1);

    expect(() =>
      evaluatePolicy(policy([duplicated, duplicated]), request),
    ).toThrow(new PolicyEvaluationError("INVALID_POLICY"));
  });

  it("rejects empty selector arrays", () => {
    const invalid = rule("empty-selector", "DENY", 1, {
      agentIds: [],
    });

    expect(() => evaluatePolicy(policy([invalid]), request)).toThrow(
      new PolicyEvaluationError("INVALID_POLICY"),
    );
  });

  it.each(["agentIds", "toolNames", "operations"] as const)(
    "rejects an ALLOW rule without a %s restriction",
    (missingSelector) => {
      const match: PolicyRule["match"] = {
        ...(missingSelector === "agentIds" ? {} : { agentIds: ["agent-a"] }),
        ...(missingSelector === "toolNames" ? {} : { toolNames: ["records"] }),
        ...(missingSelector === "operations" ? {} : { operations: ["read"] }),
      };

      expect(() =>
        evaluatePolicy(
          policy([rule("broad-allow", "ALLOW", 1, match)]),
          request,
        ),
      ).toThrow(new PolicyEvaluationError("INVALID_POLICY"));
    },
  );

  it("rejects unsupported schema versions and malformed priorities", () => {
    const invalidVersion = { ...policy(), schemaVersion: "2" };
    const invalidPriority = policy([rule("bad-priority", "DENY", -1)]);

    expect(() => evaluatePolicy(invalidVersion, request)).toThrow(
      new PolicyEvaluationError("INVALID_POLICY"),
    );
    expect(() => evaluatePolicy(invalidPriority, request)).toThrow(
      new PolicyEvaluationError("INVALID_POLICY"),
    );
  });
});

describe("agent action request schema", () => {
  it("rejects missing required attributes and unknown sensitive payload fields", () => {
    const missingEnvironment: Record<string, unknown> = { ...request };
    delete missingEnvironment.environment;
    const withPayload = {
      ...request,
      arguments: { token: "secret-value", prompt: "private-prompt" },
    };

    expect(() => evaluatePolicy(policy(), missingEnvironment)).toThrow(
      new PolicyEvaluationError("INVALID_REQUEST"),
    );
    expect(() => evaluatePolicy(policy(), withPayload)).toThrow(
      new PolicyEvaluationError("INVALID_REQUEST"),
    );
    expect(() => evaluatePolicy(policy(), withPayload)).not.toThrow(
      /secret-value|private-prompt/,
    );
  });

  it("rejects empty identity and action digest values", () => {
    expect(
      AgentActionRequestSchema.safeParse({
        ...request,
        agentId: "",
      }).success,
    ).toBe(false);
    expect(
      AgentActionRequestSchema.safeParse({
        ...request,
        actionDigest: "",
      }).success,
    ).toBe(false);
  });
});

describe("evaluatePolicy", () => {
  it("allows a matching, restricted allow rule", () => {
    const decision = evaluatePolicy(policy(), request);

    expect(decision.effect).toBe("ALLOW");
    expect(decision.reasonCode).toBe("ALLOW_RULE_MATCHED");
    expect(decision.explanation).toEqual({
      strategy: "ALLOW_RULE",
      selectedRuleId: "allow-record-read",
      matchedRuleCount: 1,
    });
  });

  it("denies without a matching allow rule", () => {
    const decision = evaluatePolicy(policy([], { rules: [] }), request);

    expect(decision.effect).toBe("DENY");
    expect(decision.reasonCode).toBe("NO_ALLOW_RULE_MATCHED");
    expect(decision.explanation.strategy).toBe("DEFAULT_DENY");
  });

  it("returns REQUIRE_APPROVAL for a matching approval rule", () => {
    const decision = evaluatePolicy(
      policy([rule("approval", "REQUIRE_APPROVAL", 1)]),
      request,
    );

    expect(decision.effect).toBe("REQUIRE_APPROVAL");
    expect(decision.reasonCode).toBe("APPROVAL_RULE_MATCHED");
  });

  it("lets a matching DENY override matching ALLOW", () => {
    const decision = evaluatePolicy(
      policy([rule("allow", "ALLOW", 1), rule("deny", "DENY", 0)]),
      request,
    );

    expect(decision.effect).toBe("DENY");
    expect(decision.reasonCode).toBe("DENY_RULE_MATCHED");
  });

  it("lets REQUIRE_APPROVAL override ALLOW", () => {
    const decision = evaluatePolicy(
      policy([
        rule("allow", "ALLOW", 100),
        rule("approval", "REQUIRE_APPROVAL", 0),
      ]),
      request,
    );

    expect(decision.effect).toBe("REQUIRE_APPROVAL");
    expect(decision.explanation.strategy).toBe("APPROVAL_OVERRIDES_ALLOW");
  });

  it("records all matching rules and selects the highest-priority deny", () => {
    const decision = evaluatePolicy(
      policy([
        rule("deny-z", "DENY", 5),
        rule("allow-a", "ALLOW", 1),
        rule("deny-a", "DENY", 10),
        rule("approval", "REQUIRE_APPROVAL", 100),
      ]),
      request,
    );

    expect(decision.matchedRuleIds).toEqual([
      "allow-a",
      "approval",
      "deny-a",
      "deny-z",
    ]);
    expect(decision.explanation.selectedRuleId).toBe("deny-a");
  });

  it("selects the highest-priority approval rule when multiple match", () => {
    const decision = evaluatePolicy(
      policy([
        rule("approval-low", "REQUIRE_APPROVAL", 3),
        rule("approval-high", "REQUIRE_APPROVAL", 8),
      ]),
      request,
    );

    expect(decision.effect).toBe("REQUIRE_APPROVAL");
    expect(decision.explanation.selectedRuleId).toBe("approval-high");
  });

  it("breaks equal-priority ties by ascending rule ID", () => {
    const decision = evaluatePolicy(
      policy([rule("rule-z", "ALLOW", 10), rule("rule-a", "ALLOW", 10)]),
      request,
    );

    expect(decision.explanation.selectedRuleId).toBe("rule-a");
  });

  it("uses the same stable tie-break when selecting a matching deny rule", () => {
    const decision = evaluatePolicy(
      policy([rule("deny-z", "DENY", 10), rule("deny-a", "DENY", 10)]),
      request,
    );

    expect(decision.effect).toBe("DENY");
    expect(decision.explanation.selectedRuleId).toBe("deny-a");
  });

  it("produces identical results for different rule orderings", () => {
    const rules = [
      rule("allow", "ALLOW", 10),
      rule("approval", "REQUIRE_APPROVAL", 10),
      rule("deny-a", "DENY", 1),
      rule("deny-b", "DENY", 1),
    ];

    expect(evaluatePolicy(policy(rules), request)).toEqual(
      evaluatePolicy(policy([...rules].reverse()), request),
    );
  });

  it("denies a mismatched tenant even when an allow rule matches", () => {
    const decision = evaluatePolicy(policy([rule("allow", "ALLOW", 1)]), {
      ...request,
      tenantId: "tenant-b",
    });

    expect(decision.effect).toBe("DENY");
    expect(decision.reasonCode).toBe("POLICY_TENANT_MISMATCH");
    expect(decision.matchedRuleIds).toEqual([]);
  });

  it.each(["draft", "disabled"] as const)(
    "denies when policy status is %s",
    (status) => {
      const decision = evaluatePolicy(
        policy([rule("allow", "ALLOW", 1)], { status }),
        request,
      );

      expect(decision.effect).toBe("DENY");
      expect(decision.reasonCode).toBe("POLICY_NOT_ACTIVE");
    },
  );

  it("denies when a constrained resource attribute is absent", () => {
    const decision = evaluatePolicy(
      policy([
        rule("resource-allow", "ALLOW", 1, {
          agentIds: ["agent-a"],
          toolNames: ["records"],
          operations: ["read"],
          resourceTypes: ["record"],
        }),
      ]),
      { ...request, resource: undefined },
    );

    expect(decision.effect).toBe("DENY");
    expect(decision.reasonCode).toBe("NO_ALLOW_RULE_MATCHED");
  });

  it("requires every constrained dimension to match", () => {
    const decision = evaluatePolicy(
      policy([
        rule("scoped-allow", "ALLOW", 1, {
          agentIds: ["agent-a", "agent-b"],
          toolNames: ["records"],
          operations: ["read"],
          resourceTypes: ["record"],
          resourceIds: ["record-42"],
          environments: ["staging"],
        }),
      ]),
      request,
    );

    expect(decision.effect).toBe("DENY");
  });

  it("matches values within a selector using OR", () => {
    const decision = evaluatePolicy(
      policy([
        rule("multi-agent-allow", "ALLOW", 1, {
          agentIds: ["agent-other", "agent-a"],
          toolNames: ["records"],
          operations: ["read", "list"],
        }),
      ]),
      request,
    );

    expect(decision.effect).toBe("ALLOW");
  });

  it("binds the decision to request identity and opaque action digest", () => {
    const decision = evaluatePolicy(policy(), request);

    expect(decision).toMatchObject({
      policyId: "policy-main",
      policyVersion: "v1.2.3",
      requestId: "request-001",
      tenantId: "tenant-a",
      agentId: "agent-a",
      actionDigest: "sha256:opaque-action-fingerprint",
    });
  });

  it("preserves policy version and does not include raw action payloads", () => {
    const decision = evaluatePolicy(policy(), request);
    const serialized = JSON.stringify(decision);

    expect(decision.policyVersion).toBe("v1.2.3");
    expect(serialized).toContain(request.actionDigest);
    expect(serialized).not.toContain("prompt");
    expect(serialized).not.toContain("arguments");
    expect(serialized).not.toContain("secret");
  });

  it("does not include raw invalid values in safe validation errors", () => {
    let thrown: unknown;

    try {
      evaluatePolicy(policy(), {
        ...request,
        actionDigest: "secret-payload-not-a-valid-digest?",
        unexpected: "private-prompt-content",
      });
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toBeInstanceOf(PolicyEvaluationError);
    expect((thrown as Error).message).toBe("Action request is invalid.");
    expect((thrown as Error).message).not.toContain("private-prompt-content");
  });
});
