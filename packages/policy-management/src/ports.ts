import type {
  PolicyActorContext,
  PolicyEventPage,
  PolicyLifecycleEvent,
  PolicyPermission,
  PolicySummary,
  PolicySummaryPage,
  PolicyVersionPage,
  PolicyVersionRecord,
} from "./schema.js";

export type PolicyAuthorizationRequest = {
  permission: PolicyPermission;
  tenantId: string;
  policyId?: string;
};

export type PolicyMembershipAuthorizationRecord = {
  role: string;
};

export interface PolicyAuthorizationTransaction {
  getActiveMembershipForAuthorization(
    identityId: string,
    tenantId: string,
  ): Promise<PolicyMembershipAuthorizationRecord | undefined>;
}

export interface PolicyAuthorizationPort {
  authorize(
    actor: PolicyActorContext,
    request: PolicyAuthorizationRequest,
    transaction?: PolicyAuthorizationTransaction,
  ): Promise<void>;
}

export interface PolicyIdProvider {
  nextPolicyId(): string;
}

export interface PolicyEventIdProvider {
  nextEventId(): string;
}

export interface PolicyClock {
  now(): Date;
}

export type CreatePolicyRecord = {
  record: PolicyVersionRecord;
  events: PolicyLifecycleEvent[];
};

export type CreateVersionCommand = {
  record: PolicyVersionRecord;
  expectedAggregateRevision: number;
  events: PolicyLifecycleEvent[];
};

export type UpdateDraftCommand = {
  record: PolicyVersionRecord;
  expectedRevision: number;
  expectedAggregateRevision: number;
  events: PolicyLifecycleEvent[];
};

export type ActivateVersionCommand = {
  tenantId: string;
  policyId: string;
  versionNumber: number;
  expectedDraftRevision: number;
  expectedAggregateRevision: number;
  expectedActiveVersion?: number;
  expectedActiveRevision?: number;
  activatedRecord: PolicyVersionRecord;
  supersededRecord?: PolicyVersionRecord;
  events: PolicyLifecycleEvent[];
};

export type DisableActiveVersionCommand = {
  tenantId: string;
  policyId: string;
  versionNumber: number;
  expectedActiveRevision: number;
  expectedAggregateRevision: number;
  disabledRecord: PolicyVersionRecord;
  events: PolicyLifecycleEvent[];
};

export interface PolicyRepositoryTransaction extends PolicyAuthorizationTransaction {
  getPolicySummary(
    tenantId: string,
    policyId: string,
  ): Promise<PolicySummary | undefined>;
  listPolicySummaries(
    tenantId: string,
    afterPolicyId: string | undefined,
    limit: number,
  ): Promise<PolicySummaryPage>;
  getAggregateRevision(
    tenantId: string,
    policyId: string,
  ): Promise<number | undefined>;
  getVersion(
    tenantId: string,
    policyId: string,
    versionNumber: number,
  ): Promise<PolicyVersionRecord | undefined>;
  listVersions(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyVersionRecord[]>;
  listVersionPage(
    tenantId: string,
    policyId: string,
    afterVersionNumber: number | undefined,
    limit: number,
  ): Promise<PolicyVersionPage>;
  getActiveVersion(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyVersionRecord | undefined>;
  createPolicy(command: CreatePolicyRecord): Promise<void>;
  createDraftVersion(command: CreateVersionCommand): Promise<void>;
  updateDraft(command: UpdateDraftCommand): Promise<void>;
  activateVersion(command: ActivateVersionCommand): Promise<void>;
  disableActiveVersion(command: DisableActiveVersionCommand): Promise<void>;
  appendEvents(events: PolicyLifecycleEvent[]): Promise<void>;
  listEvents(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyLifecycleEvent[]>;
  listEventPage(
    tenantId: string,
    policyId: string,
    afterTimestamp: string | undefined,
    afterEventId: string | undefined,
    limit: number,
  ): Promise<PolicyEventPage>;
}

export type PolicyCreateIdempotencyReservationInput = {
  keyFingerprint: string;
  requestDigest: string;
  hmacKeyId: string;
};

export type PolicyCreateIdempotencyReservationAttempt =
  { status: "RESERVED" } | { status: "EXISTS" };

export type PolicyCreateIdempotencyRecord = {
  state: "PENDING" | "COMPLETED";
  requestDigest: string;
  hmacKeyId: string;
  policyReference?: { policyId: string; version: 1 };
  createdAt: string;
  completedAt?: string;
};

export interface PolicyCreateIdempotencyTransaction {
  attemptPolicyCreateIdempotencyReservation(
    input: PolicyCreateIdempotencyReservationInput,
    reservationWaitMilliseconds: number,
  ): Promise<PolicyCreateIdempotencyReservationAttempt>;
  getPolicyCreateIdempotencyReservation(
    keyFingerprint: string,
  ): Promise<PolicyCreateIdempotencyRecord | undefined>;
  completePolicyCreateIdempotencyReservation(input: {
    keyFingerprint: string;
    policyId: string;
    policyVersion: 1;
  }): Promise<void>;
}

/**
 * Each transaction callback must commit all record and event changes atomically
 * or commit none. Implementations must serialize/CAS conflicting aggregate
 * revisions and enforce one active version per tenant/policy.
 */
export interface PolicyRepository {
  transact<T>(
    work: (transaction: PolicyRepositoryTransaction) => Promise<T>,
  ): Promise<T>;
}
