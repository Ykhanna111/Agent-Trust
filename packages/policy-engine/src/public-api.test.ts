import { describe, expect, it } from "vitest";
import {
  PolicyDocumentSchema,
  PolicyEvaluationError,
  evaluatePolicy,
} from "@agenttrust/policy-engine";

describe("policy engine package exports", () => {
  it("exposes the evaluator, schemas, and safe error type", () => {
    expect(typeof evaluatePolicy).toBe("function");
    expect(typeof PolicyDocumentSchema.safeParse).toBe("function");
    expect(new PolicyEvaluationError("INVALID_POLICY").message).toBe(
      "Policy document is invalid.",
    );
  });
});
