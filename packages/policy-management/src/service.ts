import {
  PolicyDefinitionSchema,
  PolicyDocumentSchema,
  type PolicyDefinition,
  type PolicyDocument,
} from "@agenttrust/policy-engine";
import { PolicyAuthorizationDenied, PolicyManagementError } from "./errors.js";
import type {
  ActivateVersionCommand,
  PolicyAuthorizationPort,
  PolicyClock,
  PolicyEventIdProvider,
  PolicyCreateIdempotencyRecord,
  PolicyCreateIdempotencyTransaction,
  PolicyIdProvider,
  PolicyRepository,
  PolicyRepositoryTransaction,
} from "./ports.js";
import {
  PolicyActionInputSchema,
  PolicyActorContextSchema,
  PolicyLifecycleEventSchema,
  PolicyLifecycleReasonSchema,
  PolicyEventCursorSchema,
  PolicyEventPageSchema,
  PolicySummarySchema,
  PolicySummaryPageSchema,
  PolicyTargetSchema,
  PolicyVersionPageSchema,
  PolicyVersionRecordSchema,
  type PolicyActionInput,
  type PolicyActorContext,
  type PolicyLifecycleEvent,
  type PolicyLifecycleEventReason,
  type PolicyLifecycleReason,
  type PolicyEventCursor,
  type PolicyEventPage,
  type PolicyPermission,
  type PolicySummary,
  type PolicySummaryPage,
  type PolicyVersionPage,
  type PolicyVersionRecord,
} from "./schema.js";

type ServiceDependencies = {
  repository: PolicyRepository;
  authorization: PolicyAuthorizationPort;
  policyIds: PolicyIdProvider;
  eventIds: PolicyEventIdProvider;
  clock: PolicyClock;
};

function actorContext(input: unknown): PolicyActorContext {
  const parsed = PolicyActorContextSchema.safeParse(input);
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_CONTEXT");
  }
  return parsed.data;
}

function actionInput(input: unknown): PolicyActionInput {
  const parsed = PolicyActionInputSchema.safeParse(input);
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
  return parsed.data;
}

function timestamp(clock: PolicyClock): string {
  const value = clock.now();
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
  return value.toISOString();
}

function safeRecord(input: unknown): PolicyVersionRecord {
  const parsed = PolicyVersionRecordSchema.safeParse(input);
  if (!parsed.success) {
    throw new PolicyManagementError("CORRUPT_RECORD");
  }
  return parsed.data;
}

function safeDefinition(input: unknown): PolicyDefinition {
  const parsed = PolicyDefinitionSchema.safeParse(input);
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_POLICY");
  }
  return parsed.data;
}

function safeReason(input: unknown): PolicyLifecycleReason {
  const parsed = PolicyLifecycleReasonSchema.safeParse(input);
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
  return parsed.data;
}

function policyTarget(
  policyId: unknown,
  versionNumber?: unknown,
): {
  policyId: string;
  versionNumber?: number;
} {
  const parsed = PolicyTargetSchema.safeParse({
    policyId,
    ...(versionNumber === undefined ? {} : { versionNumber }),
  });
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
  return parsed.data;
}

function lifecycleEvent(
  dependencies: ServiceDependencies,
  fields: Omit<PolicyLifecycleEvent, "eventId" | "timestamp">,
): PolicyLifecycleEvent {
  const parsed = PolicyLifecycleEventSchema.safeParse({
    ...fields,
    eventId: dependencies.eventIds.nextEventId(),
    timestamp: timestamp(dependencies.clock),
  });
  if (!parsed.success) {
    throw new PolicyManagementError("INVALID_INPUT");
  }
  return parsed.data;
}

function aggregateRevision(
  transaction: PolicyRepositoryTransaction,
  tenantId: string,
  policyId: string,
): Promise<number> {
  return transaction
    .getAggregateRevision(tenantId, policyId)
    .then((revision) => {
      if (revision === undefined) {
        throw new PolicyManagementError("NOT_FOUND");
      }
      return revision;
    });
}

function versionRecord(
  input: unknown,
  tenantId: string,
  policyId: string,
  versionNumber: number,
): PolicyVersionRecord {
  const record = safeRecord(input);
  if (
    record.definition.tenantId !== tenantId ||
    record.definition.policyId !== policyId ||
    record.lifecycle.versionNumber !== versionNumber
  ) {
    throw new PolicyManagementError("CORRUPT_RECORD");
  }
  return record;
}

function nextVersionNumber(versions: PolicyVersionRecord[]): number {
  return (
    versions.reduce(
      (maximum, record) => Math.max(maximum, record.lifecycle.versionNumber),
      0,
    ) + 1
  );
}

function eventFields(
  actor: PolicyActorContext,
  policyId: string,
  versionNumber: number,
  action: PolicyLifecycleEvent["action"],
  reasonCode: PolicyLifecycleEventReason,
  outcome: PolicyLifecycleEvent["outcome"] = "SUCCEEDED",
  extras: Partial<
    Pick<
      PolicyLifecycleEvent,
      "revision" | "aggregateRevision" | "relatedVersionNumber"
    >
  > = {},
): Omit<PolicyLifecycleEvent, "eventId" | "timestamp"> {
  return {
    tenantId: actor.tenantId,
    policyId,
    versionNumber,
    actorId: actor.actorId,
    action,
    outcome,
    reasonCode,
    ...extras,
  };
}

export class PolicyManagementService {
  constructor(private readonly dependencies: ServiceDependencies) {}

  async createPolicy(
    actorInput: unknown,
    input: unknown,
  ): Promise<PolicyVersionRecord> {
    const actor = actorContext(actorInput);
    const parsedInput = actionInput(input);
    const { record, event } = this.createPolicyRecords(actor, parsedInput);

    return this.withAuthorization(
      actor,
      "policy:create",
      record.definition.policyId,
      1,
      async (transaction) => {
        await transaction.createPolicy({ record, events: [event] });
        return record;
      },
    );
  }

  async createPolicyIdempotently(
    actorInput: unknown,
    prepareRequest: () => PreparedPolicyCreateIdempotencyRequest,
    verifyDigest: (
      prepared: PreparedPolicyCreateIdempotencyRequest,
      stored: PolicyCreateIdempotencyRecord,
    ) => "MATCH" | "MISMATCH" | "UNAVAILABLE",
    reservationWaitMilliseconds: number,
  ): Promise<PolicyCreateIdempotencyResult> {
    const actor = actorContext(actorInput);
    if (
      !Number.isSafeInteger(reservationWaitMilliseconds) ||
      reservationWaitMilliseconds < 1 ||
      reservationWaitMilliseconds > 2_147_483_647
    ) {
      throw new PolicyManagementError("IDEMPOTENCY_UNAVAILABLE");
    }

    return this.dependencies.repository.transact(async (transaction) => {
      await this.authorizeInTransaction(actor, "policy:create", transaction);
      const prepared = prepareRequest();
      const parsedInput = actionInput(prepared.input);
      const idempotency = policyCreateIdempotencyTransaction(transaction);
      const reservation =
        await idempotency.attemptPolicyCreateIdempotencyReservation(
          {
            keyFingerprint: prepared.keyFingerprint,
            requestDigest: prepared.requestDigest,
            hmacKeyId: prepared.hmacKeyId,
          },
          reservationWaitMilliseconds,
        );

      if (reservation.status === "EXISTS") {
        const stored = await idempotency.getPolicyCreateIdempotencyReservation(
          prepared.keyFingerprint,
        );
        if (stored === undefined || stored.state !== "COMPLETED") {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        const verification = verifyDigest(prepared, stored);
        if (verification === "UNAVAILABLE") {
          throw new PolicyManagementError("IDEMPOTENCY_KEY_UNAVAILABLE");
        }
        if (verification !== "MATCH") {
          throw new PolicyManagementError("IDEMPOTENCY_KEY_REUSED");
        }

        const reference = stored.policyReference;
        if (
          reference === undefined ||
          reference.version !== 1 ||
          !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(reference.policyId)
        ) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        await this.authorizeInTransaction(
          actor,
          "policy:read",
          transaction,
          reference.policyId,
        );
        const record = await transaction.getVersion(
          actor.tenantId,
          reference.policyId,
          reference.version,
        );
        if (
          record === undefined ||
          record.definition.tenantId !== actor.tenantId ||
          record.definition.policyId !== reference.policyId ||
          record.lifecycle.versionNumber !== reference.version
        ) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        return { outcome: "REPLAYED", record };
      }

      const { record, event } = this.createPolicyRecords(actor, parsedInput);
      await transaction.createPolicy({ record, events: [event] });
      await idempotency.completePolicyCreateIdempotencyReservation({
        keyFingerprint: prepared.keyFingerprint,
        policyId: record.definition.policyId,
        policyVersion: 1,
      });
      return { outcome: "CREATED", record };
    });
  }

  async updateDraft(
    actorInput: unknown,
    policyId: string,
    versionNumber: number,
    expectedRevision: number,
    expectedAggregateRevision: number,
    definitionInput: unknown,
  ): Promise<PolicyVersionRecord> {
    const actor = actorContext(actorInput);
    policyTarget(policyId, versionNumber);
    if (!Number.isInteger(expectedRevision) || expectedRevision < 1) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    if (
      !Number.isInteger(expectedAggregateRevision) ||
      expectedAggregateRevision < 1
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    return this.withAuthorization(
      actor,
      "policy:edit",
      policyId,
      versionNumber,
      async (transaction) => {
        const current = await this.loadVersion(
          transaction,
          actor.tenantId,
          policyId,
          versionNumber,
        );
        if (current.lifecycle.state !== "draft") {
          throw new PolicyManagementError("INVALID_TRANSITION");
        }
        if (current.lifecycle.revision !== expectedRevision) {
          throw new PolicyManagementError("CONFLICT");
        }

        const patch = PolicyActionInputSchema.safeParse(definitionInput);
        const definition = safeDefinition(
          patch.success
            ? { ...current.definition, ...patch.data }
            : definitionInput,
        );
        if (
          definition.policyId !== policyId ||
          definition.tenantId !== actor.tenantId ||
          definition.policyVersion !== String(versionNumber)
        ) {
          throw new PolicyManagementError("INVALID_POLICY");
        }

        const now = timestamp(this.dependencies.clock);
        const updated = safeRecord({
          definition,
          lifecycle: {
            ...current.lifecycle,
            revision: current.lifecycle.revision + 1,
            lastModifiedBy: actor.actorId,
            lastModifiedAt: now,
          },
        });
        const nextAggregateRevision = expectedAggregateRevision + 1;
        const event = lifecycleEvent(
          this.dependencies,
          eventFields(
            actor,
            policyId,
            versionNumber,
            "DRAFT_MODIFIED",
            "DRAFT_UPDATED",
            "SUCCEEDED",
            {
              revision: updated.lifecycle.revision,
              aggregateRevision: nextAggregateRevision,
            },
          ),
        );

        await transaction.updateDraft({
          record: updated,
          expectedRevision,
          expectedAggregateRevision,
          events: [event],
        });
        return updated;
      },
    );
  }

  async createVersion(
    actorInput: unknown,
    policyId: string,
    baseVersionNumber: number,
    expectedAggregateRevision: number,
  ): Promise<PolicyVersionRecord> {
    const actor = actorContext(actorInput);
    policyTarget(policyId, baseVersionNumber);
    if (
      !Number.isInteger(expectedAggregateRevision) ||
      expectedAggregateRevision < 1
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    return this.withAuthorization(
      actor,
      "policy:edit",
      policyId,
      baseVersionNumber,
      async (transaction) => {
        const base = await this.loadVersion(
          transaction,
          actor.tenantId,
          policyId,
          baseVersionNumber,
        );
        return this.createDraftFromVersion(
          transaction,
          actor,
          policyId,
          base,
          expectedAggregateRevision,
          "VERSION_CREATED",
        );
      },
    );
  }

  async validateDraftForPublication(
    actorInput: unknown,
    policyId: string,
    versionNumber: number,
    expectedRevision: number,
  ): Promise<{
    valid: true;
    policyId: string;
    versionNumber: number;
    revision: number;
  }> {
    const actor = actorContext(actorInput);
    policyTarget(policyId, versionNumber);
    if (!Number.isInteger(expectedRevision) || expectedRevision < 1) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    return this.withAuthorization(
      actor,
      "policy:publish",
      policyId,
      versionNumber,
      async (transaction) => {
        const record = await this.loadVersion(
          transaction,
          actor.tenantId,
          policyId,
          versionNumber,
        );
        if (record.lifecycle.state !== "draft") {
          throw new PolicyManagementError("INVALID_TRANSITION");
        }
        if (record.lifecycle.revision !== expectedRevision) {
          throw new PolicyManagementError("CONFLICT");
        }
        const definition = safeDefinition(record.definition);
        if (
          definition.tenantId !== actor.tenantId ||
          definition.policyId !== policyId ||
          definition.policyVersion !== String(versionNumber)
        ) {
          throw new PolicyManagementError("INVALID_POLICY");
        }

        return {
          valid: true,
          policyId,
          versionNumber,
          revision: record.lifecycle.revision,
        };
      },
    );
  }

  async publish(
    actorInput: unknown,
    policyId: string,
    versionNumber: number,
    expectedDraftRevision: number,
    expectedAggregateRevision: number,
    reasonInput?: unknown,
  ): Promise<PolicyVersionRecord> {
    const actor = actorContext(actorInput);
    policyTarget(policyId, versionNumber);
    if (
      !Number.isInteger(expectedDraftRevision) ||
      expectedDraftRevision < 1 ||
      !Number.isInteger(expectedAggregateRevision) ||
      expectedAggregateRevision < 1
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    const publicationReason =
      reasonInput === undefined ? undefined : safeReason(reasonInput);

    return this.withAuthorization(
      actor,
      "policy:publish",
      policyId,
      versionNumber,
      async (transaction) => {
        const draft = await this.loadVersion(
          transaction,
          actor.tenantId,
          policyId,
          versionNumber,
        );
        if (draft.lifecycle.state !== "draft") {
          throw new PolicyManagementError("INVALID_TRANSITION");
        }
        if (draft.lifecycle.revision !== expectedDraftRevision) {
          throw new PolicyManagementError("CONFLICT");
        }
        const definition = safeDefinition(draft.definition);
        if (
          definition.tenantId !== actor.tenantId ||
          definition.policyId !== policyId ||
          definition.policyVersion !== String(versionNumber)
        ) {
          throw new PolicyManagementError("INVALID_POLICY");
        }

        const currentActive = await transaction.getActiveVersion(
          actor.tenantId,
          policyId,
        );
        const activeRecord =
          currentActive === undefined
            ? undefined
            : versionRecord(
                currentActive,
                actor.tenantId,
                policyId,
                currentActive.lifecycle.versionNumber,
              );
        const now = timestamp(this.dependencies.clock);
        const aggregateRevisionAfter = expectedAggregateRevision + 1;

        const activatedRecord = safeRecord({
          definition,
          lifecycle: {
            ...draft.lifecycle,
            state: "active",
            revision: draft.lifecycle.revision + 1,
            lastModifiedBy: actor.actorId,
            lastModifiedAt: now,
            publishedAt: now,
            ...(publicationReason === undefined ? {} : { publicationReason }),
            ...(activeRecord === undefined
              ? {}
              : {
                  previousActiveVersion: activeRecord.lifecycle.versionNumber,
                }),
          },
        });

        let supersededRecord: PolicyVersionRecord | undefined;
        const events: PolicyLifecycleEvent[] = [
          lifecycleEvent(
            this.dependencies,
            eventFields(
              actor,
              policyId,
              versionNumber,
              "POLICY_PUBLISHED",
              "PUBLISHED",
              "SUCCEEDED",
              {
                revision: activatedRecord.lifecycle.revision,
                aggregateRevision: aggregateRevisionAfter,
              },
            ),
          ),
          lifecycleEvent(
            this.dependencies,
            eventFields(
              actor,
              policyId,
              versionNumber,
              "VERSION_ACTIVATED",
              "ACTIVATED",
              "SUCCEEDED",
              {
                revision: activatedRecord.lifecycle.revision,
                aggregateRevision: aggregateRevisionAfter,
                ...(activeRecord === undefined
                  ? {}
                  : {
                      relatedVersionNumber:
                        activeRecord.lifecycle.versionNumber,
                    }),
              },
            ),
          ),
        ];

        if (activeRecord !== undefined) {
          supersededRecord = safeRecord({
            definition: activeRecord.definition,
            lifecycle: {
              ...activeRecord.lifecycle,
              state: "superseded",
              revision: activeRecord.lifecycle.revision + 1,
              lastModifiedBy: actor.actorId,
              lastModifiedAt: now,
              supersededAt: now,
              supersededByVersion: versionNumber,
            },
          });
          events.push(
            lifecycleEvent(
              this.dependencies,
              eventFields(
                actor,
                policyId,
                activeRecord.lifecycle.versionNumber,
                "VERSION_SUPERSEDED",
                "SUPERSEDED",
                "SUCCEEDED",
                {
                  revision: supersededRecord.lifecycle.revision,
                  aggregateRevision: aggregateRevisionAfter,
                  relatedVersionNumber: versionNumber,
                },
              ),
            ),
          );
        }

        const command: ActivateVersionCommand = {
          tenantId: actor.tenantId,
          policyId,
          versionNumber,
          expectedDraftRevision,
          expectedAggregateRevision,
          ...(activeRecord === undefined
            ? {}
            : {
                expectedActiveVersion: activeRecord.lifecycle.versionNumber,
                expectedActiveRevision: activeRecord.lifecycle.revision,
              }),
          activatedRecord,
          ...(supersededRecord === undefined ? {} : { supersededRecord }),
          events,
        };
        await transaction.activateVersion(command);
        return activatedRecord;
      },
    );
  }

  async disable(
    actorInput: unknown,
    policyId: string,
    versionNumber: number,
    expectedActiveRevision: number,
    expectedAggregateRevision: number,
    reasonInput: unknown,
  ): Promise<PolicyVersionRecord> {
    const actor = actorContext(actorInput);
    policyTarget(policyId, versionNumber);
    if (
      !Number.isInteger(expectedActiveRevision) ||
      expectedActiveRevision < 1 ||
      !Number.isInteger(expectedAggregateRevision) ||
      expectedAggregateRevision < 1
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    const reason = safeReason(reasonInput);

    return this.withAuthorization(
      actor,
      "policy:disable",
      policyId,
      versionNumber,
      async (transaction) => {
        const active = await this.loadVersion(
          transaction,
          actor.tenantId,
          policyId,
          versionNumber,
        );
        if (active.lifecycle.state !== "active") {
          throw new PolicyManagementError("INVALID_TRANSITION");
        }
        if (active.lifecycle.revision !== expectedActiveRevision) {
          throw new PolicyManagementError("CONFLICT");
        }

        const now = timestamp(this.dependencies.clock);
        const disabled = safeRecord({
          definition: active.definition,
          lifecycle: {
            ...active.lifecycle,
            state: "disabled",
            revision: active.lifecycle.revision + 1,
            lastModifiedBy: actor.actorId,
            lastModifiedAt: now,
            disabledAt: now,
            disableReason: reason,
          },
        });
        const event = lifecycleEvent(
          this.dependencies,
          eventFields(
            actor,
            policyId,
            versionNumber,
            "POLICY_DISABLED",
            "DISABLED",
            "SUCCEEDED",
            {
              revision: disabled.lifecycle.revision,
              aggregateRevision: expectedAggregateRevision + 1,
            },
          ),
        );
        await transaction.disableActiveVersion({
          tenantId: actor.tenantId,
          policyId,
          versionNumber,
          expectedActiveRevision,
          expectedAggregateRevision,
          disabledRecord: disabled,
          events: [event],
        });
        return disabled;
      },
    );
  }

  async rollback(
    actorInput: unknown,
    policyId: string,
    historicalVersionNumber: number,
    expectedAggregateRevision: number,
    reasonInput: unknown,
  ): Promise<PolicyVersionRecord> {
    const actor = actorContext(actorInput);
    policyTarget(policyId, historicalVersionNumber);
    if (
      !Number.isInteger(expectedAggregateRevision) ||
      expectedAggregateRevision < 1
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    safeReason(reasonInput);

    return this.withAuthorization(
      actor,
      "policy:rollback",
      policyId,
      historicalVersionNumber,
      async (transaction) => {
        const historical = await this.loadVersion(
          transaction,
          actor.tenantId,
          policyId,
          historicalVersionNumber,
        );
        if (
          historical.lifecycle.state !== "superseded" &&
          historical.lifecycle.state !== "disabled"
        ) {
          throw new PolicyManagementError("INVALID_TRANSITION");
        }
        return this.createDraftFromVersion(
          transaction,
          actor,
          policyId,
          historical,
          expectedAggregateRevision,
          "ROLLBACK_DRAFT_CREATED",
        );
      },
    );
  }

  async getVersion(
    actorInput: unknown,
    policyId: string,
    versionNumber: number,
  ): Promise<PolicyVersionRecord> {
    const actor = actorContext(actorInput);
    policyTarget(policyId, versionNumber);
    return this.withAuthorization(
      actor,
      "policy:read",
      policyId,
      versionNumber,
      (transaction) =>
        this.loadVersion(transaction, actor.tenantId, policyId, versionNumber),
    );
  }

  async listVersions(
    actorInput: unknown,
    policyId: string,
  ): Promise<PolicyVersionRecord[]> {
    const actor = actorContext(actorInput);
    policyTarget(policyId);
    return this.withAuthorization(
      actor,
      "policy:read",
      policyId,
      1,
      async (transaction) => {
        const records = await transaction.listVersions(
          actor.tenantId,
          policyId,
        );
        return records.map((record) =>
          versionRecord(
            record,
            actor.tenantId,
            policyId,
            record.lifecycle.versionNumber,
          ),
        );
      },
    );
  }

  async listVersionPage(
    actorInput: unknown,
    policyIdInput: unknown,
    afterVersionNumberInput?: unknown,
    limitInput: unknown = 50,
  ): Promise<PolicyVersionPage> {
    const actor = actorContext(actorInput);
    const { policyId, versionNumber: afterVersionNumber } = policyTarget(
      policyIdInput,
      afterVersionNumberInput,
    );
    if (
      typeof limitInput !== "number" ||
      !Number.isInteger(limitInput) ||
      limitInput < 1 ||
      limitInput > 100
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }

    return this.withAuthorization(
      actor,
      "policy:read",
      policyId,
      1,
      async (transaction) => {
        const aggregateRevision = await transaction.getAggregateRevision(
          actor.tenantId,
          policyId,
        );
        if (aggregateRevision === undefined) {
          throw new PolicyManagementError("NOT_FOUND");
        }
        const page = await transaction.listVersionPage(
          actor.tenantId,
          policyId,
          afterVersionNumber,
          limitInput,
        );
        const parsed = PolicyVersionPageSchema.safeParse({
          items: page.items.map((record) =>
            versionRecord(
              record,
              actor.tenantId,
              policyId,
              record.lifecycle.versionNumber,
            ),
          ),
          nextAfterVersionNumber: page.nextAfterVersionNumber,
        });
        if (!parsed.success || parsed.data.items.length > limitInput) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        if (
          parsed.data.items.some(
            (record) =>
              afterVersionNumber !== undefined &&
              record.lifecycle.versionNumber <= afterVersionNumber,
          ) ||
          (parsed.data.nextAfterVersionNumber !== null &&
            parsed.data.items.length !== limitInput)
        ) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        return parsed.data;
      },
    );
  }

  async listPolicySummaries(
    actorInput: unknown,
    afterPolicyIdInput?: unknown,
    limitInput: unknown = 50,
  ): Promise<PolicySummaryPage> {
    const actor = actorContext(actorInput);
    const cursor =
      afterPolicyIdInput === undefined
        ? undefined
        : policyTarget(afterPolicyIdInput).policyId;
    if (
      typeof limitInput !== "number" ||
      !Number.isInteger(limitInput) ||
      limitInput < 1 ||
      limitInput > 100
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }

    return this.withAuthorization(
      actor,
      "policy:read",
      undefined,
      undefined,
      async (transaction) => {
        const page = await transaction.listPolicySummaries(
          actor.tenantId,
          cursor,
          limitInput,
        );
        const parsed = PolicySummaryPageSchema.safeParse(page);
        if (!parsed.success) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        if (
          parsed.data.items.some(
            (summary) => summary.tenantId !== actor.tenantId,
          ) ||
          parsed.data.items.length > limitInput ||
          (parsed.data.nextAfterPolicyId !== null &&
            parsed.data.items.length !== limitInput)
        ) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        return parsed.data;
      },
    );
  }

  async getPolicySummary(
    actorInput: unknown,
    policyIdInput: unknown,
  ): Promise<PolicySummary> {
    const actor = actorContext(actorInput);
    const { policyId } = policyTarget(policyIdInput);
    return this.withAuthorization(
      actor,
      "policy:read",
      policyId,
      1,
      async (transaction) => {
        const summary = await transaction.getPolicySummary(
          actor.tenantId,
          policyId,
        );
        if (summary === undefined) {
          throw new PolicyManagementError("NOT_FOUND");
        }
        const parsed = PolicySummarySchema.safeParse(summary);
        if (
          !parsed.success ||
          parsed.data.tenantId !== actor.tenantId ||
          parsed.data.policyId !== policyId
        ) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        return parsed.data;
      },
    );
  }

  async listEvents(
    actorInput: unknown,
    policyId: string,
  ): Promise<PolicyLifecycleEvent[]> {
    const actor = actorContext(actorInput);
    policyTarget(policyId);
    return this.withAuthorization(
      actor,
      "policy:read",
      policyId,
      1,
      (transaction) => transaction.listEvents(actor.tenantId, policyId),
    );
  }

  async listEventPage(
    actorInput: unknown,
    policyIdInput: unknown,
    afterCursorInput?: unknown,
    limitInput: unknown = 50,
  ): Promise<PolicyEventPage> {
    const actor = actorContext(actorInput);
    const { policyId } = policyTarget(policyIdInput);
    let cursor: PolicyEventCursor | undefined;
    if (afterCursorInput !== undefined) {
      const parsedCursor = PolicyEventCursorSchema.safeParse(afterCursorInput);
      if (!parsedCursor.success) {
        throw new PolicyManagementError("INVALID_INPUT");
      }
      cursor = parsedCursor.data;
    }
    if (
      typeof limitInput !== "number" ||
      !Number.isInteger(limitInput) ||
      limitInput < 1 ||
      limitInput > 100
    ) {
      throw new PolicyManagementError("INVALID_INPUT");
    }

    return this.withAuthorization(
      actor,
      "policy:read",
      policyId,
      1,
      async (transaction) => {
        const aggregateRevision = await transaction.getAggregateRevision(
          actor.tenantId,
          policyId,
        );
        if (aggregateRevision === undefined) {
          throw new PolicyManagementError("NOT_FOUND");
        }
        const page = await transaction.listEventPage(
          actor.tenantId,
          policyId,
          cursor?.timestamp,
          cursor?.eventId,
          limitInput,
        );
        const parsed = PolicyEventPageSchema.safeParse(page);
        if (
          !parsed.success ||
          parsed.data.items.length > limitInput ||
          (parsed.data.nextCursor !== null &&
            parsed.data.items.length !== limitInput) ||
          parsed.data.items.some(
            (event) =>
              event.tenantId !== actor.tenantId || event.policyId !== policyId,
          )
        ) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        return parsed.data;
      },
    );
  }

  async getActivePolicyForEvaluation(
    actorInput: unknown,
    policyId: string,
  ): Promise<PolicyDocument> {
    const actor = actorContext(actorInput);
    policyTarget(policyId);
    return this.withAuthorization(
      actor,
      "policy:read",
      policyId,
      1,
      async (transaction) => {
        const active = await transaction.getActiveVersion(
          actor.tenantId,
          policyId,
        );
        if (active === undefined) {
          throw new PolicyManagementError("NO_ACTIVE_POLICY");
        }
        const record = versionRecord(
          active,
          actor.tenantId,
          policyId,
          active.lifecycle.versionNumber,
        );
        if (record.lifecycle.state !== "active") {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        const projection = PolicyDocumentSchema.safeParse({
          ...record.definition,
          status: "active",
        });
        if (!projection.success) {
          throw new PolicyManagementError("CORRUPT_RECORD");
        }
        return projection.data;
      },
    );
  }

  private async createDraftFromVersion(
    transaction: PolicyRepositoryTransaction,
    actor: PolicyActorContext,
    policyId: string,
    base: PolicyVersionRecord,
    expectedAggregateRevision: number,
    eventAction: "VERSION_CREATED" | "ROLLBACK_DRAFT_CREATED",
  ): Promise<PolicyVersionRecord> {
    const aggregate = await aggregateRevision(
      transaction,
      actor.tenantId,
      policyId,
    );
    if (aggregate !== expectedAggregateRevision) {
      throw new PolicyManagementError("CONFLICT");
    }
    const versions = await transaction.listVersions(actor.tenantId, policyId);
    const versionNumber = nextVersionNumber(versions);
    const definition = safeDefinition({
      ...base.definition,
      policyVersion: String(versionNumber),
      tenantId: actor.tenantId,
      policyId,
    });
    const now = timestamp(this.dependencies.clock);
    const draft = safeRecord({
      definition,
      lifecycle: {
        state: "draft",
        versionNumber,
        revision: 1,
        createdBy: actor.actorId,
        lastModifiedBy: actor.actorId,
        createdAt: now,
        lastModifiedAt: now,
        derivedFromVersion: base.lifecycle.versionNumber,
      },
    });
    const aggregateRevisionAfter = expectedAggregateRevision + 1;
    const versionEvent = lifecycleEvent(
      this.dependencies,
      eventFields(
        actor,
        policyId,
        versionNumber,
        "VERSION_CREATED",
        "VERSION_CREATED",
        "SUCCEEDED",
        { revision: 1, aggregateRevision: aggregateRevisionAfter },
      ),
    );
    const events =
      eventAction === "VERSION_CREATED"
        ? [versionEvent]
        : [
            versionEvent,
            lifecycleEvent(
              this.dependencies,
              eventFields(
                actor,
                policyId,
                versionNumber,
                "ROLLBACK_DRAFT_CREATED",
                "ROLLBACK_DRAFT_CREATED",
                "SUCCEEDED",
                {
                  revision: 1,
                  aggregateRevision: aggregateRevisionAfter,
                  relatedVersionNumber: base.lifecycle.versionNumber,
                },
              ),
            ),
          ];
    await transaction.createDraftVersion({
      record: draft,
      expectedAggregateRevision,
      events,
    });
    return draft;
  }

  private async loadVersion(
    transaction: PolicyRepositoryTransaction,
    tenantId: string,
    policyId: string,
    versionNumber: number,
  ): Promise<PolicyVersionRecord> {
    policyTarget(policyId, versionNumber);
    const record = await transaction.getVersion(
      tenantId,
      policyId,
      versionNumber,
    );
    if (record === undefined) {
      throw new PolicyManagementError("NOT_FOUND");
    }
    return versionRecord(record, tenantId, policyId, versionNumber);
  }

  private async withAuthorization<T>(
    actor: PolicyActorContext,
    permission: PolicyPermission,
    policyId: string | undefined,
    versionNumber: number | undefined,
    work: (transaction: PolicyRepositoryTransaction) => Promise<T>,
  ): Promise<T> {
    try {
      return await this.dependencies.repository.transact(
        async (transaction) => {
          try {
            await this.dependencies.authorization.authorize(
              actor,
              {
                permission,
                tenantId: actor.tenantId,
                ...(policyId === undefined ? {} : { policyId }),
              },
              transaction,
            );
          } catch (error) {
            throw new PolicyManagementError(
              error instanceof PolicyAuthorizationDenied
                ? "AUTHORIZATION_DENIED"
                : "AUTHORIZATION_UNAVAILABLE",
            );
          }
          return work(transaction);
        },
      );
    } catch (error) {
      if (
        !(error instanceof PolicyManagementError) ||
        (error.code !== "AUTHORIZATION_DENIED" &&
          error.code !== "AUTHORIZATION_UNAVAILABLE")
      ) {
        throw error;
      }
      if (policyId === undefined || versionNumber === undefined) {
        throw error;
      }
      const denied = error.code === "AUTHORIZATION_DENIED";
      const event = lifecycleEvent(
        this.dependencies,
        eventFields(
          actor,
          policyId,
          versionNumber,
          "AUTHORIZATION_FAILED",
          denied ? "AUTHORIZATION_DENIED" : "AUTHORIZATION_UNAVAILABLE",
          denied ? "DENIED" : "FAILED",
        ),
      );
      await this.dependencies.repository.transact((transaction) =>
        transaction.appendEvents([event]),
      );
      throw error;
    }
  }

  private createPolicyRecords(
    actor: PolicyActorContext,
    parsedInput: PolicyActionInput,
  ): { record: PolicyVersionRecord; event: PolicyLifecycleEvent } {
    const policyId = this.dependencies.policyIds.nextPolicyId();
    policyTarget(policyId, 1);
    const definition = safeDefinition({
      schemaVersion: "1",
      policyId,
      policyVersion: "1",
      tenantId: actor.tenantId,
      ...parsedInput,
    });
    const now = timestamp(this.dependencies.clock);
    const record = safeRecord({
      definition,
      lifecycle: {
        state: "draft",
        versionNumber: 1,
        revision: 1,
        createdBy: actor.actorId,
        lastModifiedBy: actor.actorId,
        createdAt: now,
        lastModifiedAt: now,
      },
    });
    const event = lifecycleEvent(
      this.dependencies,
      eventFields(
        actor,
        policyId,
        1,
        "POLICY_CREATED",
        "CREATED",
        "SUCCEEDED",
        { revision: 1, aggregateRevision: 1 },
      ),
    );
    return { record, event };
  }

  private async authorizeInTransaction(
    actor: PolicyActorContext,
    permission: PolicyPermission,
    transaction: PolicyRepositoryTransaction,
    policyId?: string,
  ): Promise<void> {
    try {
      await this.dependencies.authorization.authorize(
        actor,
        {
          permission,
          tenantId: actor.tenantId,
          ...(policyId === undefined ? {} : { policyId }),
        },
        transaction,
      );
    } catch (error) {
      throw new PolicyManagementError(
        error instanceof PolicyAuthorizationDenied
          ? "AUTHORIZATION_DENIED"
          : "AUTHORIZATION_UNAVAILABLE",
      );
    }
  }
}

export type PreparedPolicyCreateIdempotencyRequest = {
  input: unknown;
  canonicalRequest: string;
  keyFingerprint: string;
  requestDigest: string;
  hmacKeyId: string;
};

export type PolicyCreateIdempotencyResult = {
  outcome: "CREATED" | "REPLAYED";
  record: PolicyVersionRecord;
};

function policyCreateIdempotencyTransaction(
  transaction: PolicyRepositoryTransaction,
): PolicyRepositoryTransaction & PolicyCreateIdempotencyTransaction {
  if (!isPolicyCreateIdempotencyTransaction(transaction)) {
    throw new PolicyManagementError("IDEMPOTENCY_UNAVAILABLE");
  }
  return transaction;
}

function isPolicyCreateIdempotencyTransaction(
  transaction: PolicyRepositoryTransaction,
): transaction is PolicyRepositoryTransaction &
  PolicyCreateIdempotencyTransaction {
  const candidate = transaction as Partial<PolicyCreateIdempotencyTransaction>;
  return (
    typeof candidate.attemptPolicyCreateIdempotencyReservation === "function" &&
    typeof candidate.getPolicyCreateIdempotencyReservation === "function" &&
    typeof candidate.completePolicyCreateIdempotencyReservation === "function"
  );
}

export type { PolicyDefinition };
