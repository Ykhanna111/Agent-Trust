export type PolicyEvaluationErrorCode = "INVALID_POLICY" | "INVALID_REQUEST";

const safeMessages: Record<PolicyEvaluationErrorCode, string> = {
  INVALID_POLICY: "Policy document is invalid.",
  INVALID_REQUEST: "Action request is invalid.",
};

export class PolicyEvaluationError extends Error {
  constructor(readonly code: PolicyEvaluationErrorCode) {
    super(safeMessages[code]);
    this.name = "PolicyEvaluationError";
  }
}
