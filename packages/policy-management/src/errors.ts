export type PolicyManagementErrorCode =
  | "INVALID_CONTEXT"
  | "INVALID_INPUT"
  | "AUTHORIZATION_DENIED"
  | "AUTHORIZATION_UNAVAILABLE"
  | "IDEMPOTENCY_KEY_REUSED"
  | "IDEMPOTENCY_KEY_UNAVAILABLE"
  | "IDEMPOTENCY_UNAVAILABLE"
  | "NOT_FOUND"
  | "CONFLICT"
  | "INVALID_TRANSITION"
  | "INVALID_POLICY"
  | "NO_ACTIVE_POLICY"
  | "CORRUPT_RECORD";

const messages: Record<PolicyManagementErrorCode, string> = {
  INVALID_CONTEXT: "Trusted actor context is invalid.",
  INVALID_INPUT: "Policy management input is invalid.",
  AUTHORIZATION_DENIED: "Policy operation is not authorized.",
  AUTHORIZATION_UNAVAILABLE: "Policy authorization is unavailable.",
  IDEMPOTENCY_KEY_REUSED:
    "Idempotency key was already used for another request.",
  IDEMPOTENCY_KEY_UNAVAILABLE:
    "An idempotency verification key is unavailable.",
  IDEMPOTENCY_UNAVAILABLE: "Policy idempotency is unavailable.",
  NOT_FOUND: "Policy version was not found.",
  CONFLICT: "Policy state changed; reload and retry the operation.",
  INVALID_TRANSITION: "Policy lifecycle transition is not permitted.",
  INVALID_POLICY: "Policy definition is invalid for this operation.",
  NO_ACTIVE_POLICY: "No active policy exists for this tenant and policy.",
  CORRUPT_RECORD: "Stored policy lifecycle record is invalid.",
};

export class PolicyManagementError extends Error {
  constructor(readonly code: PolicyManagementErrorCode) {
    super(messages[code]);
    this.name = "PolicyManagementError";
  }
}

export class PolicyAuthorizationDenied extends Error {
  constructor() {
    super("Authorization denied.");
    this.name = "PolicyAuthorizationDenied";
  }
}

export class PolicyAuthorizationUnavailable extends Error {
  constructor() {
    super("Authorization service unavailable.");
    this.name = "PolicyAuthorizationUnavailable";
  }
}

export class PolicyRepositoryConflict extends Error {
  readonly code = "CONFLICT";

  constructor() {
    super("Policy repository concurrency conflict.");
    this.name = "PolicyRepositoryConflict";
  }
}

export class PolicyIdempotencyReservationWaitTimeout extends Error {
  constructor() {
    super("Policy idempotency reservation wait timed out.");
    this.name = "PolicyIdempotencyReservationWaitTimeout";
  }
}
