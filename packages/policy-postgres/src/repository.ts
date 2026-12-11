import {
  PolicyAuthorizationDenied,
  PolicyIdempotencyReservationWaitTimeout,
  PolicyManagementError,
  PolicyRepositoryConflict,
} from "@agenttrust/policy-management";
import {
  PolicyLifecycleEventSchema,
  PolicyEventCursorSchema,
  PolicyEventPageSchema,
  PolicySummarySchema,
  PolicySummaryPageSchema,
  PolicyVersionPageSchema,
  PolicyVersionRecordSchema,
  type PolicyLifecycleEvent,
  type PolicyEventPage,
  type PolicySummary,
  type PolicySummaryPage,
  type PolicyVersionPage,
  type PolicyVersionRecord,
} from "@agenttrust/policy-management";
import type {
  PolicyCreateIdempotencyRecord,
  PolicyCreateIdempotencyReservationAttempt,
  PolicyCreateIdempotencyReservationInput,
  PolicyCreateIdempotencyTransaction,
  PolicyRepository,
  PolicyRepositoryTransaction,
} from "@agenttrust/policy-management";
export type {
  PolicyCreateIdempotencyRecord,
  PolicyCreateIdempotencyReservationAttempt,
  PolicyCreateIdempotencyReservationInput,
  PolicyCreateIdempotencyTransaction,
} from "@agenttrust/policy-management";
import { Pool, type PoolClient, type QueryResultRow } from "pg";
import {
  parsePolicyPostgresConfig,
  type PolicyPostgresConfig,
} from "./config.js";
import { PolicyPostgresUnavailable } from "./errors.js";

type VersionRow = QueryResultRow & {
  tenant_id: string;
  policy_id: string;
  version_number: number;
  definition: unknown;
  lifecycle_state: string;
  revision: number;
  created_by: string;
  last_modified_by: string;
  created_at: Date | string;
  last_modified_at: Date | string;
  published_at: Date | string | null;
  superseded_at: Date | string | null;
  disabled_at: Date | string | null;
  publication_reason: string | null;
  disable_reason: string | null;
  previous_active_version: number | null;
  superseded_by_version: number | null;
  derived_from_version: number | null;
};

type EventRow = QueryResultRow & {
  event_id: string;
  tenant_id: string;
  policy_id: string;
  version_number: number;
  actor_id: string;
  action: string;
  event_timestamp: Date | string;
  outcome: string;
  revision: number | null;
  aggregate_revision: number | null;
  related_version_number: number | null;
  reason_code: string;
};

type PolicySummaryRow = QueryResultRow & {
  tenant_id: string;
  policy_id: string;
  aggregate_revision: number;
  latest_version_number: number;
  active_version_number: number | null;
};

type PolicyCreateIdempotencyRow = QueryResultRow & {
  state: string;
  request_digest: string;
  hmac_key_id: string;
  policy_id: string | null;
  policy_version: number | null;
  created_at: Date | string;
  completed_at: Date | string | null;
};

const versionColumns = `
  tenant_id, policy_id, version_number, definition, lifecycle_state, revision,
  created_by, last_modified_by, created_at, last_modified_at, published_at,
  superseded_at, disabled_at, publication_reason, disable_reason,
  previous_active_version, superseded_by_version, derived_from_version
`;

function isManagementError(
  error: unknown,
): error is
  PolicyManagementError | PolicyRepositoryConflict | PolicyAuthorizationDenied {
  return (
    error instanceof PolicyManagementError ||
    error instanceof PolicyRepositoryConflict ||
    error instanceof PolicyIdempotencyReservationWaitTimeout ||
    error instanceof PolicyAuthorizationDenied
  );
}

function isEngineGeneratedLockTimeoutError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "55P03" &&
    "routine" in error &&
    error.routine === "ProcessInterrupts"
  );
}

const expectedPolicyUniqueConflicts = new Set([
  "policies_pkey",
  "policy_versions_pkey",
  "policy_versions_one_active_per_policy",
  "policy_lifecycle_events_pkey",
]);

function isExpectedPolicyUniqueConflict(
  error: unknown,
): error is { code: "23505"; constraint: string } {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "23505" &&
    "constraint" in error &&
    typeof error.constraint === "string" &&
    expectedPolicyUniqueConflicts.has(error.constraint)
  );
}

function mapDatabaseError(error: unknown): Error {
  if (isManagementError(error)) {
    return error;
  }
  if (isExpectedPolicyUniqueConflict(error)) {
    return new PolicyRepositoryConflict();
  }
  return new PolicyPostgresUnavailable();
}

function timestamp(value: Date | string): string {
  const parsed = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(parsed.getTime())) {
    throw new PolicyManagementError("CORRUPT_RECORD");
  }
  return parsed.toISOString();
}

function optionalTimestamp(value: Date | string | null): string | undefined {
  return value === null ? undefined : timestamp(value);
}

function assertPolicyCreateIdempotencyInput(
  input: PolicyCreateIdempotencyReservationInput,
): void {
  if (!/^v1:[0-9a-f]{64}$/.test(input.keyFingerprint)) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
  if (
    typeof input.requestDigest !== "string" ||
    !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(input.requestDigest) ||
    Buffer.from(input.requestDigest, "base64url").toString("base64url") !==
      input.requestDigest ||
    typeof input.hmacKeyId !== "string" ||
    !/^[A-Za-z0-9_-]{1,64}$/.test(input.hmacKeyId)
  ) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
}

function policyCreateIdempotencyRecordFromRow(
  row: PolicyCreateIdempotencyRow,
): PolicyCreateIdempotencyRecord {
  if (
    (row.state !== "PENDING" && row.state !== "COMPLETED") ||
    typeof row.request_digest !== "string" ||
    typeof row.hmac_key_id !== "string"
  ) {
    throw new PolicyManagementError("CORRUPT_RECORD");
  }
  if (row.state === "PENDING") {
    if (
      row.policy_id !== null ||
      row.policy_version !== null ||
      row.completed_at !== null
    ) {
      throw new PolicyManagementError("CORRUPT_RECORD");
    }
    return {
      state: "PENDING",
      requestDigest: row.request_digest,
      hmacKeyId: row.hmac_key_id,
      createdAt: timestamp(row.created_at),
    };
  }
  if (
    row.policy_id === null ||
    row.policy_version !== 1 ||
    row.completed_at === null
  ) {
    throw new PolicyManagementError("CORRUPT_RECORD");
  }
  return {
    state: "COMPLETED",
    requestDigest: row.request_digest,
    hmacKeyId: row.hmac_key_id,
    policyReference: { policyId: row.policy_id, version: 1 },
    createdAt: timestamp(row.created_at),
    completedAt: timestamp(row.completed_at),
  };
}

function versionFromRow(row: VersionRow): PolicyVersionRecord {
  const parsed = PolicyVersionRecordSchema.safeParse({
    definition: row.definition,
    lifecycle: {
      state: row.lifecycle_state,
      versionNumber: row.version_number,
      revision: row.revision,
      createdBy: row.created_by,
      lastModifiedBy: row.last_modified_by,
      createdAt: timestamp(row.created_at),
      lastModifiedAt: timestamp(row.last_modified_at),
      ...(optionalTimestamp(row.published_at) === undefined
        ? {}
        : { publishedAt: optionalTimestamp(row.published_at) }),
      ...(optionalTimestamp(row.superseded_at) === undefined
        ? {}
        : { supersededAt: optionalTimestamp(row.superseded_at) }),
      ...(optionalTimestamp(row.disabled_at) === undefined
        ? {}
        : { disabledAt: optionalTimestamp(row.disabled_at) }),
      ...(row.publication_reason === null
        ? {}
        : { publicationReason: row.publication_reason }),
      ...(row.disable_reason === null
        ? {}
        : { disableReason: row.disable_reason }),
      ...(row.previous_active_version === null
        ? {}
        : { previousActiveVersion: row.previous_active_version }),
      ...(row.superseded_by_version === null
        ? {}
        : { supersededByVersion: row.superseded_by_version }),
      ...(row.derived_from_version === null
        ? {}
        : { derivedFromVersion: row.derived_from_version }),
    },
  });
  if (
    !parsed.success ||
    parsed.data.definition.tenantId !== row.tenant_id ||
    parsed.data.definition.policyId !== row.policy_id
  ) {
    throw new PolicyManagementError("CORRUPT_RECORD");
  }
  return parsed.data;
}

function eventFromRow(row: EventRow): PolicyLifecycleEvent {
  const parsed = PolicyLifecycleEventSchema.safeParse({
    eventId: row.event_id,
    tenantId: row.tenant_id,
    policyId: row.policy_id,
    versionNumber: row.version_number,
    actorId: row.actor_id,
    action: row.action,
    timestamp:
      typeof row.event_timestamp === "string"
        ? row.event_timestamp
        : timestamp(row.event_timestamp),
    outcome: row.outcome,
    ...(row.revision === null ? {} : { revision: row.revision }),
    ...(row.aggregate_revision === null
      ? {}
      : { aggregateRevision: row.aggregate_revision }),
    ...(row.related_version_number === null
      ? {}
      : { relatedVersionNumber: row.related_version_number }),
    reasonCode: row.reason_code,
  });
  if (!parsed.success) {
    throw new PolicyManagementError("CORRUPT_RECORD");
  }
  return parsed.data;
}

function validateRecord(input: unknown): PolicyVersionRecord {
  const parsed = PolicyVersionRecordSchema.safeParse(input);
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_POLICY");
  }
  return parsed.data;
}

function validateEvent(input: unknown): PolicyLifecycleEvent {
  const parsed = PolicyLifecycleEventSchema.safeParse(input);
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
  return parsed.data;
}

function sameDefinition(
  left: PolicyVersionRecord["definition"],
  right: PolicyVersionRecord["definition"],
): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assertEventScope(
  events: PolicyLifecycleEvent[],
  tenantId: string,
  policyId: string,
): void {
  if (
    events.some(
      (event) => event.tenantId !== tenantId || event.policyId !== policyId,
    )
  ) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
}

class PostgresPolicyTransaction implements PolicyPostgresTransaction {
  private tenantId?: string;
  private identityId?: string;

  constructor(private readonly client: PoolClient) {}

  async attemptPolicyCreateIdempotencyReservation(
    input: PolicyCreateIdempotencyReservationInput,
    reservationWaitMilliseconds: number,
  ): Promise<PolicyCreateIdempotencyReservationAttempt> {
    assertPolicyCreateIdempotencyInput(input);
    if (
      !Number.isSafeInteger(reservationWaitMilliseconds) ||
      reservationWaitMilliseconds < 1 ||
      reservationWaitMilliseconds > 2_147_483_647
    ) {
      throw new PolicyManagementError("IDEMPOTENCY_UNAVAILABLE");
    }
    const { tenantId, identityId } = this.requireIdempotencyContext();
    await this.client.query("SELECT set_config('lock_timeout', $1, true)", [
      `${reservationWaitMilliseconds}ms`,
    ]);
    let result;
    try {
      result = await this.client.query(
        `INSERT INTO policy_create_idempotency (
           tenant_id, identity_id, operation, operation_version,
           key_fingerprint, request_digest, hmac_key_id, state
         ) VALUES ($1, $2, 'policy.create', 1, $3, $4, $5, 'PENDING')
         ON CONFLICT (
           tenant_id, identity_id, operation, operation_version, key_fingerprint
         ) DO NOTHING`,
        [
          tenantId,
          identityId,
          input.keyFingerprint,
          input.requestDigest,
          input.hmacKeyId,
        ],
      );
    } catch (error) {
      if (isEngineGeneratedLockTimeoutError(error)) {
        throw new PolicyIdempotencyReservationWaitTimeout();
      }
      throw error;
    }
    await this.client.query("SELECT set_config('lock_timeout', '0', true)");
    return result.rowCount === 1
      ? { status: "RESERVED" }
      : { status: "EXISTS" };
  }

  async getPolicyCreateIdempotencyReservation(
    keyFingerprint: string,
  ): Promise<PolicyCreateIdempotencyRecord | undefined> {
    if (!/^v1:[0-9a-f]{64}$/.test(keyFingerprint)) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    const { tenantId, identityId } = this.requireIdempotencyContext();
    const result = await this.client.query<PolicyCreateIdempotencyRow>(
      `SELECT state, request_digest, hmac_key_id, policy_id, policy_version,
              created_at, completed_at
       FROM policy_create_idempotency
       WHERE tenant_id = $1 AND identity_id = $2
         AND operation = 'policy.create' AND operation_version = 1
         AND key_fingerprint = $3`,
      [tenantId, identityId, keyFingerprint],
    );
    const row = result.rows[0];
    return row === undefined
      ? undefined
      : policyCreateIdempotencyRecordFromRow(row);
  }

  async completePolicyCreateIdempotencyReservation(input: {
    keyFingerprint: string;
    policyId: string;
    policyVersion: 1;
  }): Promise<void> {
    if (
      !/^v1:[0-9a-f]{64}$/.test(input.keyFingerprint) ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.policyId) ||
      input.policyVersion !== 1
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    const { tenantId, identityId } = this.requireIdempotencyContext();
    const result = await this.client.query(
      `UPDATE policy_create_idempotency
       SET state = 'COMPLETED', policy_id = $4, policy_version = $5,
           completed_at = clock_timestamp()
       WHERE tenant_id = $1 AND identity_id = $2
         AND operation = 'policy.create' AND operation_version = 1
         AND key_fingerprint = $3 AND state = 'PENDING'`,
      [
        tenantId,
        identityId,
        input.keyFingerprint,
        input.policyId,
        input.policyVersion,
      ],
    );
    if (result.rowCount !== 1) {
      throw new PolicyRepositoryConflict();
    }
  }

  async getPolicySummary(
    tenantId: string,
    policyId: string,
  ): Promise<PolicySummary | undefined> {
    await this.setTenant(tenantId);
    const result = await this.client.query<PolicySummaryRow>(
      `SELECT p.tenant_id, p.policy_id, p.aggregate_revision,
              latest.version_number AS latest_version_number,
              active.version_number AS active_version_number
       FROM policies p
       JOIN LATERAL (
         SELECT v.version_number
         FROM policy_versions v
         WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
         ORDER BY v.version_number DESC
         LIMIT 1
       ) latest ON true
       LEFT JOIN LATERAL (
         SELECT v.version_number
         FROM policy_versions v
         WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
           AND v.lifecycle_state = 'active'
         LIMIT 1
       ) active ON true
       WHERE p.tenant_id = $1 AND p.policy_id = $2`,
      [tenantId, policyId],
    );
    const row = result.rows[0];
    if (row === undefined) return undefined;
    const parsed = PolicySummarySchema.safeParse({
      tenantId: row.tenant_id,
      policyId: row.policy_id,
      aggregateRevision: row.aggregate_revision,
      latestVersionNumber: row.latest_version_number,
      activeVersionNumber: row.active_version_number,
    });
    if (!parsed.success) {
      throw new PolicyManagementError("CORRUPT_RECORD");
    }
    return parsed.data;
  }

  async listPolicySummaries(
    tenantId: string,
    afterPolicyId: string | undefined,
    limit: number,
  ): Promise<PolicySummaryPage> {
    if (
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > 100 ||
      (afterPolicyId !== undefined &&
        (typeof afterPolicyId !== "string" ||
          !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(afterPolicyId)))
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    await this.setTenant(tenantId);
    const result =
      afterPolicyId === undefined
        ? await this.client.query<PolicySummaryRow>(
            `SELECT p.tenant_id, p.policy_id, p.aggregate_revision,
              latest.version_number AS latest_version_number,
              active.version_number AS active_version_number
             FROM policies p
             JOIN LATERAL (
               SELECT v.version_number
               FROM policy_versions v
               WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
               ORDER BY v.version_number DESC
               LIMIT 1
             ) latest ON true
             LEFT JOIN LATERAL (
               SELECT v.version_number
               FROM policy_versions v
               WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
                 AND v.lifecycle_state = 'active'
               LIMIT 1
             ) active ON true
             WHERE p.tenant_id = $1
             ORDER BY p.policy_id ASC
             LIMIT $2`,
            [tenantId, limit + 1],
          )
        : await this.client.query<PolicySummaryRow>(
            `SELECT p.tenant_id, p.policy_id, p.aggregate_revision,
                    latest.version_number AS latest_version_number,
                    active.version_number AS active_version_number
             FROM policies p
             JOIN LATERAL (
               SELECT v.version_number
               FROM policy_versions v
               WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
               ORDER BY v.version_number DESC
               LIMIT 1
             ) latest ON true
             LEFT JOIN LATERAL (
               SELECT v.version_number
               FROM policy_versions v
               WHERE v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
                 AND v.lifecycle_state = 'active'
               LIMIT 1
             ) active ON true
             WHERE p.tenant_id = $1 AND p.policy_id > $2
             ORDER BY p.policy_id ASC
             LIMIT $3`,
            [tenantId, afterPolicyId, limit + 1],
          );
    const hasNextPage = result.rows.length > limit;
    const rows = result.rows.slice(0, limit);
    const parsed = PolicySummaryPageSchema.safeParse({
      items: rows.map((row) => ({
        tenantId: row.tenant_id,
        policyId: row.policy_id,
        aggregateRevision: row.aggregate_revision,
        latestVersionNumber: row.latest_version_number,
        activeVersionNumber: row.active_version_number,
      })),
      nextAfterPolicyId: hasNextPage ? (rows.at(-1)?.policy_id ?? null) : null,
    });
    if (!parsed.success) {
      throw new PolicyManagementError("CORRUPT_RECORD");
    }
    return parsed.data;
  }

  async getActiveMembershipForAuthorization(
    identityId: string,
    tenantId: string,
  ): Promise<{ role: string } | undefined> {
    await this.setIdentity(identityId);
    await this.setTenant(tenantId);
    const result = await this.client.query<{ role: string }>(
      `SELECT m.role
       FROM tenant_memberships m
       JOIN external_identities i ON i.identity_id = m.identity_id
       JOIN tenants t ON t.tenant_id = m.tenant_id
       WHERE m.identity_id = $1 AND m.tenant_id = $2
         AND i.status = 'active' AND m.status = 'active' AND t.status = 'active'
       FOR SHARE OF i, m, t`,
      [identityId, tenantId],
    );
    return result.rows[0];
  }

  async getAggregateRevision(
    tenantId: string,
    policyId: string,
  ): Promise<number | undefined> {
    await this.setTenant(tenantId);
    const result = await this.client.query<{ aggregate_revision: number }>(
      `SELECT aggregate_revision FROM policies
       WHERE tenant_id = $1 AND policy_id = $2`,
      [tenantId, policyId],
    );
    return result.rows[0]?.aggregate_revision;
  }

  async getVersion(
    tenantId: string,
    policyId: string,
    versionNumber: number,
  ): Promise<PolicyVersionRecord | undefined> {
    await this.setTenant(tenantId);
    const result = await this.client.query<VersionRow>(
      `SELECT ${versionColumns} FROM policy_versions
       WHERE tenant_id = $1 AND policy_id = $2 AND version_number = $3`,
      [tenantId, policyId, versionNumber],
    );
    return result.rows[0] === undefined
      ? undefined
      : versionFromRow(result.rows[0]);
  }

  async listVersions(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyVersionRecord[]> {
    await this.setTenant(tenantId);
    const result = await this.client.query<VersionRow>(
      `SELECT ${versionColumns} FROM policy_versions
       WHERE tenant_id = $1 AND policy_id = $2
       ORDER BY version_number ASC`,
      [tenantId, policyId],
    );
    return result.rows.map(versionFromRow);
  }

  async listVersionPage(
    tenantId: string,
    policyId: string,
    afterVersionNumber: number | undefined,
    limit: number,
  ): Promise<PolicyVersionPage> {
    if (
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > 100 ||
      (afterVersionNumber !== undefined &&
        (!Number.isInteger(afterVersionNumber) ||
          afterVersionNumber < 1 ||
          afterVersionNumber > 2_147_483_647))
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    await this.setTenant(tenantId);
    const result =
      afterVersionNumber === undefined
        ? await this.client.query<VersionRow>(
            `SELECT ${versionColumns} FROM policy_versions
             WHERE tenant_id = $1 AND policy_id = $2
             ORDER BY version_number ASC
             LIMIT $3`,
            [tenantId, policyId, limit + 1],
          )
        : await this.client.query<VersionRow>(
            `SELECT ${versionColumns} FROM policy_versions
             WHERE tenant_id = $1 AND policy_id = $2 AND version_number > $3
             ORDER BY version_number ASC
             LIMIT $4`,
            [tenantId, policyId, afterVersionNumber, limit + 1],
          );
    const hasNextPage = result.rows.length > limit;
    const rows = result.rows.slice(0, limit);
    const parsed = PolicyVersionPageSchema.safeParse({
      items: rows.map(versionFromRow),
      nextAfterVersionNumber: hasNextPage
        ? (rows.at(-1)?.version_number ?? null)
        : null,
    });
    if (!parsed.success) {
      throw new PolicyManagementError("CORRUPT_RECORD");
    }
    return parsed.data;
  }

  async getActiveVersion(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyVersionRecord | undefined> {
    await this.setTenant(tenantId);
    const result = await this.client.query<VersionRow>(
      `SELECT ${versionColumns} FROM policy_versions
       WHERE tenant_id = $1 AND policy_id = $2 AND lifecycle_state = 'active'`,
      [tenantId, policyId],
    );
    if (result.rows.length > 1) {
      throw new PolicyManagementError("CORRUPT_RECORD");
    }
    return result.rows[0] === undefined
      ? undefined
      : versionFromRow(result.rows[0]);
  }

  async createPolicy(command: {
    record: PolicyVersionRecord;
    events: PolicyLifecycleEvent[];
  }): Promise<void> {
    const record = validateRecord(command.record);
    const { tenantId, policyId } = record.definition;
    if (
      record.lifecycle.state !== "draft" ||
      record.lifecycle.versionNumber !== 1
    ) {
      throw new PolicyManagementError("INVALID_POLICY");
    }
    const events = command.events.map(validateEvent);
    assertEventScope(events, tenantId, policyId);
    if (
      !events.some(
        (event) =>
          event.action === "POLICY_CREATED" &&
          event.versionNumber === 1 &&
          event.outcome === "SUCCEEDED",
      )
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    await this.setTenant(tenantId);
    await this.client.query(
      `INSERT INTO policies
         (tenant_id, policy_id, aggregate_revision, created_by, created_at, updated_at)
       VALUES ($1, $2, 1, $3, $4, $5)`,
      [
        tenantId,
        policyId,
        record.lifecycle.createdBy,
        record.lifecycle.createdAt,
        record.lifecycle.lastModifiedAt,
      ],
    );
    await this.insertVersion(record);
    await this.insertEvents(events);
  }

  async createDraftVersion(command: {
    record: PolicyVersionRecord;
    expectedAggregateRevision: number;
    events: PolicyLifecycleEvent[];
  }): Promise<void> {
    const record = validateRecord(command.record);
    const { tenantId, policyId } = record.definition;
    await this.lockAggregate(
      tenantId,
      policyId,
      command.expectedAggregateRevision,
    );
    const latest = await this.client.query<{ version_number: number }>(
      `SELECT version_number FROM policy_versions
       WHERE tenant_id = $1 AND policy_id = $2
       ORDER BY version_number DESC LIMIT 1`,
      [tenantId, policyId],
    );
    const latestVersion = latest.rows[0]?.version_number ?? 0;
    if (
      record.lifecycle.state !== "draft" ||
      record.lifecycle.versionNumber !== latestVersion + 1 ||
      record.lifecycle.derivedFromVersion === undefined
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = command.events.map(validateEvent);
    assertEventScope(events, tenantId, policyId);
    await this.insertVersion(record);
    await this.incrementAggregate(
      tenantId,
      policyId,
      command.expectedAggregateRevision,
    );
    await this.insertEvents(events);
  }

  async updateDraft(command: {
    record: PolicyVersionRecord;
    expectedRevision: number;
    expectedAggregateRevision: number;
    events: PolicyLifecycleEvent[];
  }): Promise<void> {
    const record = validateRecord(command.record);
    const { tenantId, policyId } = record.definition;
    await this.lockAggregate(
      tenantId,
      policyId,
      command.expectedAggregateRevision,
    );
    const current = await this.getVersion(
      tenantId,
      policyId,
      record.lifecycle.versionNumber,
    );
    if (
      current === undefined ||
      current.lifecycle.state !== "draft" ||
      current.lifecycle.revision !== command.expectedRevision ||
      record.lifecycle.state !== "draft" ||
      record.lifecycle.revision !== command.expectedRevision + 1 ||
      record.definition.tenantId !== current.definition.tenantId ||
      record.definition.policyId !== current.definition.policyId ||
      record.definition.policyVersion !== current.definition.policyVersion
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = command.events.map(validateEvent);
    assertEventScope(events, tenantId, policyId);
    await this.updateVersionState(record, command.expectedRevision, "draft");
    await this.incrementAggregate(
      tenantId,
      policyId,
      command.expectedAggregateRevision,
    );
    await this.insertEvents(events);
  }

  async activateVersion(command: {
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
  }): Promise<void> {
    const { tenantId, policyId } = command;
    await this.lockAggregate(
      tenantId,
      policyId,
      command.expectedAggregateRevision,
    );
    const draft = await this.getVersion(
      tenantId,
      policyId,
      command.versionNumber,
    );
    const currentActive = await this.getActiveVersion(tenantId, policyId);
    if (
      draft === undefined ||
      draft.lifecycle.state !== "draft" ||
      draft.lifecycle.revision !== command.expectedDraftRevision ||
      (currentActive === undefined
        ? command.expectedActiveVersion !== undefined ||
          command.expectedActiveRevision !== undefined ||
          command.supersededRecord !== undefined
        : command.expectedActiveVersion !==
            currentActive.lifecycle.versionNumber ||
          command.expectedActiveRevision !== currentActive.lifecycle.revision ||
          command.supersededRecord === undefined)
    ) {
      throw new PolicyRepositoryConflict();
    }
    const activated = validateRecord(command.activatedRecord);
    if (
      activated.lifecycle.state !== "active" ||
      activated.lifecycle.versionNumber !== command.versionNumber ||
      activated.lifecycle.revision !== draft.lifecycle.revision + 1 ||
      !sameDefinition(activated.definition, draft.definition)
    ) {
      throw new PolicyRepositoryConflict();
    }

    let superseded: PolicyVersionRecord | undefined;
    if (currentActive !== undefined) {
      superseded = validateRecord(command.supersededRecord);
      if (
        superseded.lifecycle.state !== "superseded" ||
        superseded.lifecycle.versionNumber !==
          currentActive.lifecycle.versionNumber ||
        superseded.lifecycle.revision !==
          currentActive.lifecycle.revision + 1 ||
        !sameDefinition(superseded.definition, currentActive.definition)
      ) {
        throw new PolicyRepositoryConflict();
      }
      await this.updateVersionState(
        superseded,
        currentActive.lifecycle.revision,
        "active",
      );
    }
    await this.updateVersionState(
      activated,
      command.expectedDraftRevision,
      "draft",
    );
    await this.incrementAggregate(
      tenantId,
      policyId,
      command.expectedAggregateRevision,
    );
    const events = command.events.map(validateEvent);
    assertEventScope(events, tenantId, policyId);
    await this.insertEvents(events);
  }

  async disableActiveVersion(command: {
    tenantId: string;
    policyId: string;
    versionNumber: number;
    expectedActiveRevision: number;
    expectedAggregateRevision: number;
    disabledRecord: PolicyVersionRecord;
    events: PolicyLifecycleEvent[];
  }): Promise<void> {
    await this.lockAggregate(
      command.tenantId,
      command.policyId,
      command.expectedAggregateRevision,
    );
    const current = await this.getVersion(
      command.tenantId,
      command.policyId,
      command.versionNumber,
    );
    const disabled = validateRecord(command.disabledRecord);
    if (
      current === undefined ||
      current.lifecycle.state !== "active" ||
      current.lifecycle.revision !== command.expectedActiveRevision ||
      disabled.lifecycle.state !== "disabled" ||
      disabled.lifecycle.versionNumber !== command.versionNumber ||
      disabled.lifecycle.revision !== current.lifecycle.revision + 1 ||
      !sameDefinition(disabled.definition, current.definition)
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = command.events.map(validateEvent);
    assertEventScope(events, command.tenantId, command.policyId);
    await this.updateVersionState(
      disabled,
      command.expectedActiveRevision,
      "active",
    );
    await this.incrementAggregate(
      command.tenantId,
      command.policyId,
      command.expectedAggregateRevision,
    );
    await this.insertEvents(events);
  }

  async appendEvents(input: PolicyLifecycleEvent[]): Promise<void> {
    const events = input.map(validateEvent);
    if (
      events.some(
        (event) =>
          event.action !== "AUTHORIZATION_FAILED" ||
          event.outcome === "SUCCEEDED",
      )
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    for (const tenantId of new Set(events.map((event) => event.tenantId))) {
      await this.setTenant(tenantId);
      await this.insertEvents(
        events.filter((event) => event.tenantId === tenantId),
      );
    }
  }

  async listEvents(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyLifecycleEvent[]> {
    await this.setTenant(tenantId);
    const result = await this.client.query<EventRow>(
      `SELECT event_id, tenant_id, policy_id, version_number, actor_id, action,
              to_char(event_timestamp AT TIME ZONE 'UTC',
                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS event_timestamp,
              outcome, revision, aggregate_revision,
              related_version_number, reason_code
       FROM policy_lifecycle_events
       WHERE tenant_id = $1 AND policy_id = $2
       ORDER BY event_timestamp ASC, event_id ASC`,
      [tenantId, policyId],
    );
    return result.rows.map(eventFromRow);
  }

  async listEventPage(
    tenantId: string,
    policyId: string,
    afterTimestamp: string | undefined,
    afterEventId: string | undefined,
    limit: number,
  ): Promise<PolicyEventPage> {
    if (
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > 100 ||
      (afterTimestamp === undefined) !== (afterEventId === undefined)
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    if (afterTimestamp !== undefined) {
      const cursor = PolicyEventCursorSchema.safeParse({
        timestamp: afterTimestamp,
        eventId: afterEventId,
      });
      if (!cursor.success) {
        throw new PolicyManagementError("INVALID_INPUT");
      }
    }

    await this.setTenant(tenantId);
    const result =
      afterTimestamp === undefined
        ? await this.client.query<EventRow>(
            `SELECT event_id, tenant_id, policy_id, version_number, actor_id, action,
                    to_char(event_timestamp AT TIME ZONE 'UTC',
                      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS event_timestamp,
                    outcome, revision, aggregate_revision,
                    related_version_number, reason_code
             FROM policy_lifecycle_events
             WHERE tenant_id = $1 AND policy_id = $2
             ORDER BY event_timestamp ASC, event_id ASC
             LIMIT $3`,
            [tenantId, policyId, limit + 1],
          )
        : await this.client.query<EventRow>(
            `SELECT event_id, tenant_id, policy_id, version_number, actor_id, action,
                    to_char(event_timestamp AT TIME ZONE 'UTC',
                      'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS event_timestamp,
                    outcome, revision, aggregate_revision,
                    related_version_number, reason_code
             FROM policy_lifecycle_events
             WHERE tenant_id = $1 AND policy_id = $2
               AND (event_timestamp, event_id) > ($3::timestamptz, $4::text)
             ORDER BY event_timestamp ASC, event_id ASC
             LIMIT $5`,
            [tenantId, policyId, afterTimestamp, afterEventId, limit + 1],
          );
    const hasNextPage = result.rows.length > limit;
    const rows = result.rows.slice(0, limit).map(eventFromRow);
    const last = rows.at(-1);
    const parsed = PolicyEventPageSchema.safeParse({
      items: rows,
      nextCursor:
        hasNextPage && last !== undefined
          ? { timestamp: last.timestamp, eventId: last.eventId }
          : null,
    });
    if (!parsed.success) {
      throw new PolicyManagementError("CORRUPT_RECORD");
    }
    return parsed.data;
  }

  private requireIdempotencyContext(): {
    tenantId: string;
    identityId: string;
  } {
    if (this.tenantId === undefined || this.identityId === undefined) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    return { tenantId: this.tenantId, identityId: this.identityId };
  }

  private async setTenant(tenantId: string): Promise<void> {
    if (this.tenantId !== undefined && this.tenantId !== tenantId) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    this.tenantId = tenantId;
    await this.client.query(
      "SELECT set_config('agenttrust.tenant_id', $1, true)",
      [tenantId],
    );
  }

  private async setIdentity(identityId: string): Promise<void> {
    if (this.identityId !== undefined && this.identityId !== identityId) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    this.identityId = identityId;
    await this.client.query(
      "SELECT set_config('agenttrust.identity_id', $1, true)",
      [identityId],
    );
  }

  private async lockAggregate(
    tenantId: string,
    policyId: string,
    expectedRevision: number,
  ): Promise<void> {
    await this.setTenant(tenantId);
    const result = await this.client.query<{ aggregate_revision: number }>(
      `SELECT aggregate_revision FROM policies
       WHERE tenant_id = $1 AND policy_id = $2 FOR UPDATE`,
      [tenantId, policyId],
    );
    if (result.rows[0] === undefined) {
      throw new PolicyRepositoryConflict();
    }
    if (result.rows[0].aggregate_revision !== expectedRevision) {
      throw new PolicyRepositoryConflict();
    }
  }

  private async incrementAggregate(
    tenantId: string,
    policyId: string,
    expectedRevision: number,
  ): Promise<void> {
    const result = await this.client.query(
      `UPDATE policies SET aggregate_revision = aggregate_revision + 1,
         updated_at = clock_timestamp()
       WHERE tenant_id = $1 AND policy_id = $2 AND aggregate_revision = $3`,
      [tenantId, policyId, expectedRevision],
    );
    if (result.rowCount !== 1) {
      throw new PolicyRepositoryConflict();
    }
  }

  private versionParameters(
    record: PolicyVersionRecord,
  ): (string | number | null)[] {
    const { definition, lifecycle } = record;
    return [
      definition.tenantId,
      definition.policyId,
      lifecycle.versionNumber,
      JSON.stringify(definition),
      lifecycle.state,
      lifecycle.revision,
      lifecycle.createdBy,
      lifecycle.lastModifiedBy,
      lifecycle.createdAt,
      lifecycle.lastModifiedAt,
      lifecycle.publishedAt ?? null,
      lifecycle.supersededAt ?? null,
      lifecycle.disabledAt ?? null,
      lifecycle.publicationReason ?? null,
      lifecycle.disableReason ?? null,
      lifecycle.previousActiveVersion ?? null,
      lifecycle.supersededByVersion ?? null,
      lifecycle.derivedFromVersion ?? null,
    ];
  }

  private async insertVersion(record: PolicyVersionRecord): Promise<void> {
    const parameters = this.versionParameters(record);
    await this.client.query(
      `INSERT INTO policy_versions
       (${versionColumns})
       VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10,
               $11, $12, $13, $14, $15, $16, $17, $18)`,
      parameters,
    );
  }

  private async updateVersionState(
    record: PolicyVersionRecord,
    expectedRevision: number,
    expectedState: string,
  ): Promise<void> {
    const parameters = this.versionParameters(record);
    const result = await this.client.query(
      `UPDATE policy_versions SET
         definition = $4::jsonb, lifecycle_state = $5, revision = $6,
         created_by = $7, last_modified_by = $8, created_at = $9,
         last_modified_at = $10,
         published_at = $11, superseded_at = $12, disabled_at = $13,
         publication_reason = $14, disable_reason = $15,
         previous_active_version = $16, superseded_by_version = $17,
         derived_from_version = $18
       WHERE tenant_id = $1 AND policy_id = $2 AND version_number = $3
         AND revision = $19 AND lifecycle_state = $20`,
      [...parameters, expectedRevision, expectedState],
    );
    if (result.rowCount !== 1) {
      throw new PolicyRepositoryConflict();
    }
  }

  private async insertEvents(events: PolicyLifecycleEvent[]): Promise<void> {
    for (const event of events) {
      await this.setTenant(event.tenantId);
      await this.client.query(
        `INSERT INTO policy_lifecycle_events (
          event_id, tenant_id, policy_id, version_number, actor_id, action,
          event_timestamp, outcome, revision, aggregate_revision,
          related_version_number, reason_code
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
        [
          event.eventId,
          event.tenantId,
          event.policyId,
          event.versionNumber,
          event.actorId,
          event.action,
          event.timestamp,
          event.outcome,
          event.revision ?? null,
          event.aggregateRevision ?? null,
          event.relatedVersionNumber ?? null,
          event.reasonCode,
        ],
      );
    }
  }
}

export interface PolicyPostgresRepository extends PolicyRepository {
  transact<T>(
    work: (transaction: PolicyPostgresTransaction) => Promise<T>,
  ): Promise<T>;
  close(): Promise<void>;
}

export type PolicyPostgresTransaction = PolicyRepositoryTransaction &
  PolicyCreateIdempotencyTransaction;

export function createPolicyPostgresRepository(
  input: PolicyPostgresConfig | NodeJS.ProcessEnv = parsePolicyPostgresConfig(),
): PolicyPostgresRepository {
  const parsedConfig =
    "connectionString" in input ? input : parsePolicyPostgresConfig(input);
  const config = parsePolicyPostgresConfig({
    DATABASE_URL: parsedConfig.connectionString,
    POLICY_POSTGRES_POOL_SIZE: String(parsedConfig.maxConnections),
  });
  const pool = new Pool({
    connectionString: config.connectionString,
    max: config.maxConnections,
    connectionTimeoutMillis: 5_000,
    idleTimeoutMillis: 30_000,
    application_name: "agenttrust-policy-management",
  });
  pool.on("error", () => {
    process.emitWarning("An idle policy PostgreSQL connection failed.");
  });

  return {
    async close() {
      await pool.end();
    },
    async transact<T>(
      work: (transaction: PolicyPostgresTransaction) => Promise<T>,
    ): Promise<T> {
      let client: PoolClient;
      try {
        client = await pool.connect();
      } catch {
        throw new PolicyPostgresUnavailable();
      }
      let discardClient = false;
      const onClientError = () => {
        discardClient = true;
      };
      client.on("error", onClientError);
      try {
        await client.query("BEGIN");
        const result = await work(new PostgresPolicyTransaction(client));
        await client.query("COMMIT");
        return result;
      } catch (error) {
        try {
          await client.query("ROLLBACK");
        } catch {
          discardClient = true;
        }
        throw mapDatabaseError(error);
      } finally {
        if (!discardClient) {
          client.off("error", onClientError);
        }
        client.release(discardClient);
      }
    },
  };
}
