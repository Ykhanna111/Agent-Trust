import {
  PolicyLifecycleEventSchema,
  PolicyEventCursorSchema,
  PolicyEventPageSchema,
  PolicySummarySchema,
  PolicyVersionPageSchema,
  type PolicySummaryPage,
  type PolicyEventPage,
  type PolicyVersionPage,
  PolicyVersionRecordSchema,
  type PolicyLifecycleEvent,
  type PolicyVersionRecord,
} from "../schema.js";
import { PolicyManagementError, PolicyRepositoryConflict } from "../errors.js";
import type {
  ActivateVersionCommand,
  CreatePolicyRecord,
  CreateVersionCommand,
  DisableActiveVersionCommand,
  PolicyRepository,
  PolicyRepositoryTransaction,
  UpdateDraftCommand,
} from "../ports.js";

type Aggregate = {
  revision: number;
  versions: Map<number, PolicyVersionRecord>;
};

type RepositoryState = {
  aggregates: Map<string, Aggregate>;
  events: PolicyLifecycleEvent[];
};

function aggregateKey(tenantId: string, policyId: string): string {
  return JSON.stringify([tenantId, policyId]);
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

function compareEvents(
  left: Pick<PolicyLifecycleEvent, "timestamp" | "eventId">,
  right: Pick<PolicyLifecycleEvent, "timestamp" | "eventId">,
): number {
  const timestampOrder =
    Date.parse(left.timestamp) - Date.parse(right.timestamp);
  if (timestampOrder !== 0) return timestampOrder;
  return left.eventId < right.eventId
    ? -1
    : left.eventId > right.eventId
      ? 1
      : 0;
}

function validRecord(input: unknown): PolicyVersionRecord {
  const parsed = PolicyVersionRecordSchema.safeParse(input);
  if (!parsed.success) {
    throw new Error("Invalid policy record supplied to the test repository.");
  }
  return parsed.data;
}

function validEvents(events: PolicyLifecycleEvent[]): PolicyLifecycleEvent[] {
  return events.map((event) => {
    const parsed = PolicyLifecycleEventSchema.safeParse(event);
    if (!parsed.success) {
      throw new Error(
        "Invalid lifecycle event supplied to the test repository.",
      );
    }
    return parsed.data;
  });
}

class InMemoryTransaction implements PolicyRepositoryTransaction {
  constructor(
    private readonly state: RepositoryState,
    private readonly shouldFailEventWrite: () => boolean,
  ) {}

  async getActiveMembershipForAuthorization(): Promise<undefined> {
    return undefined;
  }

  async getPolicySummary(tenantId: string, policyId: string) {
    const aggregate = this.state.aggregates.get(
      aggregateKey(tenantId, policyId),
    );
    if (aggregate === undefined) return undefined;
    const versions = [...aggregate.versions.values()];
    const parsed = PolicySummarySchema.safeParse({
      tenantId,
      policyId,
      aggregateRevision: aggregate.revision,
      latestVersionNumber: Math.max(
        ...versions.map((record) => record.lifecycle.versionNumber),
      ),
      activeVersionNumber:
        versions.find((record) => record.lifecycle.state === "active")
          ?.lifecycle.versionNumber ?? null,
    });
    if (!parsed.success) {
      throw new Error("Invalid policy summary in the test repository.");
    }
    return parsed.data;
  }

  async listPolicySummaries(
    tenantId: string,
    afterPolicyId: string | undefined,
    limit: number,
  ): Promise<PolicySummaryPage> {
    const summaries = [...this.state.aggregates.entries()]
      .map(([key, aggregate]) => {
        const [aggregateTenantId, policyId] = JSON.parse(key) as [
          string,
          string,
        ];
        if (aggregateTenantId !== tenantId) {
          return undefined;
        }
        const versions = [...aggregate.versions.values()];
        return {
          tenantId: aggregateTenantId,
          policyId,
          aggregateRevision: aggregate.revision,
          latestVersionNumber: Math.max(
            ...versions.map((record) => record.lifecycle.versionNumber),
          ),
          activeVersionNumber:
            versions.find((record) => record.lifecycle.state === "active")
              ?.lifecycle.versionNumber ?? null,
        };
      })
      .filter(
        (summary): summary is NonNullable<typeof summary> =>
          summary !== undefined &&
          (afterPolicyId === undefined || summary.policyId > afterPolicyId),
      )
      .sort((left, right) =>
        left.policyId < right.policyId
          ? -1
          : left.policyId > right.policyId
            ? 1
            : 0,
      );
    const hasNextPage = summaries.length > limit;
    const items = summaries.slice(0, limit);
    return {
      items,
      nextAfterPolicyId: hasNextPage ? (items.at(-1)?.policyId ?? null) : null,
    };
  }

  async getAggregateRevision(
    tenantId: string,
    policyId: string,
  ): Promise<number | undefined> {
    return this.state.aggregates.get(aggregateKey(tenantId, policyId))
      ?.revision;
  }

  async getVersion(
    tenantId: string,
    policyId: string,
    versionNumber: number,
  ): Promise<PolicyVersionRecord | undefined> {
    const record = this.state.aggregates
      .get(aggregateKey(tenantId, policyId))
      ?.versions.get(versionNumber);
    return record === undefined ? undefined : clone(record);
  }

  async listVersions(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyVersionRecord[]> {
    const aggregate = this.state.aggregates.get(
      aggregateKey(tenantId, policyId),
    );
    return aggregate === undefined
      ? []
      : [...aggregate.versions.values()]
          .sort(
            (left, right) =>
              left.lifecycle.versionNumber - right.lifecycle.versionNumber,
          )
          .map(clone);
  }

  async listVersionPage(
    tenantId: string,
    policyId: string,
    afterVersionNumber: number | undefined,
    limit: number,
  ): Promise<PolicyVersionPage> {
    const records = await this.listVersions(tenantId, policyId);
    const filtered = records.filter(
      (record) =>
        afterVersionNumber === undefined ||
        record.lifecycle.versionNumber > afterVersionNumber,
    );
    const hasNextPage = filtered.length > limit;
    const items = filtered.slice(0, limit);
    const parsed = PolicyVersionPageSchema.safeParse({
      items,
      nextAfterVersionNumber: hasNextPage
        ? (items.at(-1)?.lifecycle.versionNumber ?? null)
        : null,
    });
    if (!parsed.success) {
      throw new Error("Invalid policy version page in the test repository.");
    }
    return parsed.data;
  }

  async getActiveVersion(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyVersionRecord | undefined> {
    const active = (await this.listVersions(tenantId, policyId)).filter(
      (record) => record.lifecycle.state === "active",
    );
    if (active.length > 1) {
      throw new Error("Policy aggregate contains multiple active versions.");
    }
    return active[0];
  }

  async createPolicy(command: CreatePolicyRecord): Promise<void> {
    const record = validRecord(command.record);
    const key = aggregateKey(
      record.definition.tenantId,
      record.definition.policyId,
    );
    if (
      this.state.aggregates.has(key) ||
      record.lifecycle.state !== "draft" ||
      record.lifecycle.versionNumber !== 1
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = validEvents(command.events);
    this.state.aggregates.set(key, {
      revision: 1,
      versions: new Map([[1, clone(record)]]),
    });
    await this.appendEvents(events);
  }

  async createDraftVersion(command: CreateVersionCommand): Promise<void> {
    const record = validRecord(command.record);
    const key = aggregateKey(
      record.definition.tenantId,
      record.definition.policyId,
    );
    const aggregate = this.requireAggregate(key);
    this.expectAggregateRevision(aggregate, command.expectedAggregateRevision);
    const highestVersion = Math.max(...aggregate.versions.keys());
    if (
      record.lifecycle.state !== "draft" ||
      record.lifecycle.versionNumber !== highestVersion + 1 ||
      record.lifecycle.derivedFromVersion === undefined ||
      !aggregate.versions.has(record.lifecycle.derivedFromVersion)
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = validEvents(command.events);
    aggregate.versions.set(record.lifecycle.versionNumber, clone(record));
    aggregate.revision += 1;
    await this.appendEvents(events);
  }

  async updateDraft(command: UpdateDraftCommand): Promise<void> {
    const record = validRecord(command.record);
    const aggregate = this.requireAggregate(
      aggregateKey(record.definition.tenantId, record.definition.policyId),
    );
    this.expectAggregateRevision(aggregate, command.expectedAggregateRevision);
    const current = aggregate.versions.get(record.lifecycle.versionNumber);
    if (
      current === undefined ||
      current.lifecycle.state !== "draft" ||
      current.lifecycle.revision !== command.expectedRevision ||
      record.lifecycle.state !== "draft" ||
      record.lifecycle.revision !== command.expectedRevision + 1 ||
      record.definition.policyId !== current.definition.policyId ||
      record.definition.policyVersion !== current.definition.policyVersion ||
      record.definition.tenantId !== current.definition.tenantId
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = validEvents(command.events);
    aggregate.versions.set(record.lifecycle.versionNumber, clone(record));
    aggregate.revision += 1;
    await this.appendEvents(events);
  }

  async activateVersion(command: ActivateVersionCommand): Promise<void> {
    const aggregate = this.requireAggregate(
      aggregateKey(command.tenantId, command.policyId),
    );
    this.expectAggregateRevision(aggregate, command.expectedAggregateRevision);
    const draft = aggregate.versions.get(command.versionNumber);
    const active = [...aggregate.versions.values()].find(
      (record) => record.lifecycle.state === "active",
    );
    if (
      draft === undefined ||
      draft.lifecycle.state !== "draft" ||
      draft.lifecycle.revision !== command.expectedDraftRevision ||
      (active === undefined
        ? command.expectedActiveVersion !== undefined ||
          command.expectedActiveRevision !== undefined ||
          command.supersededRecord !== undefined
        : command.expectedActiveVersion !== active.lifecycle.versionNumber ||
          command.expectedActiveRevision !== active.lifecycle.revision ||
          command.supersededRecord === undefined)
    ) {
      throw new PolicyRepositoryConflict();
    }
    const activated = validRecord(command.activatedRecord);
    if (
      activated.lifecycle.state !== "active" ||
      activated.lifecycle.versionNumber !== command.versionNumber ||
      activated.lifecycle.revision !== draft.lifecycle.revision + 1 ||
      JSON.stringify(activated.definition) !== JSON.stringify(draft.definition)
    ) {
      throw new PolicyRepositoryConflict();
    }
    const superseded =
      command.supersededRecord === undefined
        ? undefined
        : validRecord(command.supersededRecord);
    if (
      active !== undefined &&
      (superseded === undefined ||
        superseded.lifecycle.state !== "superseded" ||
        superseded.lifecycle.versionNumber !== active.lifecycle.versionNumber ||
        superseded.lifecycle.revision !== active.lifecycle.revision + 1 ||
        JSON.stringify(superseded.definition) !==
          JSON.stringify(active.definition))
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = validEvents(command.events);
    aggregate.versions.set(command.versionNumber, clone(activated));
    if (superseded !== undefined) {
      aggregate.versions.set(
        superseded.lifecycle.versionNumber,
        clone(superseded),
      );
    }
    aggregate.revision += 1;
    await this.appendEvents(events);
  }

  async disableActiveVersion(
    command: DisableActiveVersionCommand,
  ): Promise<void> {
    const aggregate = this.requireAggregate(
      aggregateKey(command.tenantId, command.policyId),
    );
    this.expectAggregateRevision(aggregate, command.expectedAggregateRevision);
    const current = aggregate.versions.get(command.versionNumber);
    const disabled = validRecord(command.disabledRecord);
    if (
      current === undefined ||
      current.lifecycle.state !== "active" ||
      current.lifecycle.revision !== command.expectedActiveRevision ||
      disabled.lifecycle.state !== "disabled" ||
      disabled.lifecycle.versionNumber !== command.versionNumber ||
      disabled.lifecycle.revision !== current.lifecycle.revision + 1 ||
      JSON.stringify(disabled.definition) !== JSON.stringify(current.definition)
    ) {
      throw new PolicyRepositoryConflict();
    }
    const events = validEvents(command.events);
    aggregate.versions.set(command.versionNumber, clone(disabled));
    aggregate.revision += 1;
    await this.appendEvents(events);
  }

  async appendEvents(events: PolicyLifecycleEvent[]): Promise<void> {
    const validated = validEvents(events);
    if (this.shouldFailEventWrite()) {
      throw new Error("Injected lifecycle event persistence failure.");
    }
    const existingIds = new Set(
      this.state.events.map((event) => event.eventId),
    );
    if (validated.some((event) => existingIds.has(event.eventId))) {
      throw new PolicyRepositoryConflict();
    }
    this.state.events.push(...validated.map(clone));
  }

  async listEvents(
    tenantId: string,
    policyId: string,
  ): Promise<PolicyLifecycleEvent[]> {
    return this.state.events
      .filter(
        (event) => event.tenantId === tenantId && event.policyId === policyId,
      )
      .sort(compareEvents)
      .map(clone);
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
    const cursor =
      afterTimestamp === undefined
        ? undefined
        : PolicyEventCursorSchema.safeParse({
            timestamp: afterTimestamp,
            eventId: afterEventId,
          });
    if (cursor !== undefined && !cursor.success) {
      throw new PolicyManagementError("INVALID_INPUT");
    }
    const ordered = this.state.events
      .filter(
        (event) =>
          event.tenantId === tenantId &&
          event.policyId === policyId &&
          (cursor === undefined || compareEvents(event, cursor.data) > 0),
      )
      .sort(compareEvents);
    const hasNextPage = ordered.length > limit;
    const items = ordered.slice(0, limit).map(clone);
    const last = items.at(-1);
    const parsed = PolicyEventPageSchema.safeParse({
      items,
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

  private requireAggregate(key: string): Aggregate {
    const aggregate = this.state.aggregates.get(key);
    if (aggregate === undefined) {
      throw new PolicyRepositoryConflict();
    }
    return aggregate;
  }

  private expectAggregateRevision(
    aggregate: Aggregate,
    expectedRevision: number,
  ): void {
    if (aggregate.revision !== expectedRevision) {
      throw new PolicyRepositoryConflict();
    }
  }
}

export class InMemoryPolicyRepository implements PolicyRepository {
  private state: RepositoryState = { aggregates: new Map(), events: [] };
  private queue: Promise<void> = Promise.resolve();
  private failEventWrite = false;

  failNextEventWrite(): void {
    this.failEventWrite = true;
  }

  async transact<T>(
    work: (transaction: PolicyRepositoryTransaction) => Promise<T>,
  ): Promise<T> {
    const previous = this.queue;
    let release!: () => void;
    this.queue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    const workingState = clone(this.state);
    try {
      const result = await work(
        new InMemoryTransaction(workingState, () => {
          if (!this.failEventWrite) {
            return false;
          }
          this.failEventWrite = false;
          return true;
        }),
      );
      this.state = workingState;
      return clone(result);
    } finally {
      release();
    }
  }
}
