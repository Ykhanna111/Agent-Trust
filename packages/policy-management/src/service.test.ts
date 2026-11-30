import { describe, expect, it } from "vitest";
import {
  PolicyAuthorizationDenied,
  PolicyAuthorizationUnavailable,
  PolicyManagementService,
  type PolicyPermission,
  type PolicyRepository,
} from "./index.js";
import {
  InMemoryPolicyRepository,
  TestPolicyAuthorization,
} from "./testing/index.js";
import type {
  PolicyClock,
  PolicyEventIdProvider,
  PolicyIdProvider,
} from "./ports.js";
import type { PolicyActorContext } from "./schema.js";

const actor: PolicyActorContext = {
  actorId: "operator-1",
  tenantId: "tenant-1",
};

const allowPermissions: PolicyPermission[] = [
  "policy:create",
  "policy:read",
  "policy:edit",
  "policy:publish",
  "policy:disable",
  "policy:rollback",
];

let policySequence = 0;
let eventSequence = 0;

function harness(
  permissions = allowPermissions,
  repository = new InMemoryPolicyRepository(),
) {
  let timeSequence = 0;
  let latestPolicyId = "";
  const policyIds: PolicyIdProvider = {
    nextPolicyId: () => {
      latestPolicyId = `policy-${++policySequence}`;
      return latestPolicyId;
    },
  };
  const eventIds: PolicyEventIdProvider = {
    nextEventId: () => `event-${++eventSequence}`,
  };
  const clock: PolicyClock = {
    now: () => new Date(Date.UTC(2026, 0, 1, 0, 0, timeSequence++)),
  };
  const service = new PolicyManagementService({
    repository,
    authorization: new TestPolicyAuthorization(permissions),
    policyIds,
    eventIds,
    clock,
  });
  return {
    service,
    repository,
    getLatestPolicyId: () => latestPolicyId,
  };
}

function policyInput(name = "Constrained policy") {
  return {
    name,
    rules: [
      {
        ruleId: "allow-read",
        effect: "ALLOW" as const,
        priority: 10,
        match: {
          agentIds: ["agent-1"],
          toolNames: ["catalog"],
          operations: ["read"],
        },
      },
    ],
  };
}

async function createAndPublish(
  service: PolicyManagementService,
  name?: string,
) {
  const draft = await service.createPolicy(actor, policyInput(name));
  const active = await service.publish(
    actor,
    draft.definition.policyId,
    1,
    1,
    1,
  );
  return { draft, active };
}

describe("policy lifecycle management", () => {
  it("lists tenant policy summaries with exclusive keyset pagination", async () => {
    const repository = new InMemoryPolicyRepository();
    const { service } = harness(allowPermissions, repository);
    await service.createPolicy(actor, policyInput("First"));
    await service.createPolicy(actor, policyInput("Second"));
    await service.createPolicy(actor, policyInput("Third"));

    const firstPage = await service.listPolicySummaries(actor, undefined, 2);
    const secondPage = await service.listPolicySummaries(
      actor,
      firstPage.nextAfterPolicyId,
      2,
    );
    const singleItemPage = await service.listPolicySummaries(
      actor,
      undefined,
      1,
    );
    const largePage = await service.listPolicySummaries(actor, undefined, 100);

    expect(firstPage.items).toHaveLength(2);
    expect(firstPage.nextAfterPolicyId).toBe(firstPage.items[1]?.policyId);
    expect(secondPage.items).toHaveLength(1);
    expect(secondPage.nextAfterPolicyId).toBeNull();
    expect(firstPage.items.map((item) => item.policyId)).toEqual(
      [...firstPage.items.map((item) => item.policyId)].sort(),
    );
    expect(
      [...firstPage.items, ...secondPage.items].map((item) => item.policyId),
    ).toHaveLength(3);
    expect(
      secondPage.items[0]!.policyId > firstPage.items.at(-1)!.policyId,
    ).toBe(true);
    expect(singleItemPage.items).toHaveLength(1);
    expect(singleItemPage.nextAfterPolicyId).toBe(
      singleItemPage.items[0]?.policyId,
    );
    expect(largePage.items).toHaveLength(3);
    expect(largePage.nextAfterPolicyId).toBeNull();
  });

  it("retrieves a validated tenant-scoped policy summary", async () => {
    const { service } = harness();
    const draft = await service.createPolicy(actor, policyInput());

    await expect(
      service.getPolicySummary(actor, draft.definition.policyId),
    ).resolves.toEqual({
      tenantId: actor.tenantId,
      policyId: draft.definition.policyId,
      aggregateRevision: 1,
      latestVersionNumber: 1,
      activeVersionNumber: null,
    });
    await expect(
      service.getPolicySummary(actor, "policy-missing"),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(
      service.getPolicySummary(
        { actorId: actor.actorId, tenantId: "tenant-2" },
        draft.definition.policyId,
      ),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
  });

  it("returns empty pages and uses the default page size of fifty", async () => {
    const { service } = harness();
    await expect(service.listPolicySummaries(actor)).resolves.toEqual({
      items: [],
      nextAfterPolicyId: null,
    });

    for (let index = 0; index < 51; index += 1) {
      await service.createPolicy(actor, policyInput(`Policy ${index}`));
    }
    const page = await service.listPolicySummaries(actor);
    expect(page.items).toHaveLength(50);
    expect(page.nextAfterPolicyId).toBe(page.items.at(-1)?.policyId);
  });

  it("validates page-size bounds and cursor identifiers", async () => {
    const { service } = harness();
    for (const limit of [0, 101, 1.5, "10", null]) {
      await expect(
        service.listPolicySummaries(actor, undefined, limit),
      ).rejects.toMatchObject({ code: "INVALID_INPUT" });
    }
    for (const cursor of ["bad cursor", "", "a".repeat(129), null]) {
      await expect(
        service.listPolicySummaries(actor, cursor, 10),
      ).rejects.toMatchObject({ code: "INVALID_INPUT" });
    }
    await expect(
      service.listPolicySummaries(actor, undefined, 1),
    ).resolves.toMatchObject({ items: [], nextAfterPolicyId: null });
    await expect(
      service.listPolicySummaries(actor, undefined, 100),
    ).resolves.toMatchObject({ items: [], nextAfterPolicyId: null });
  });

  it("fails closed on tenant-level authorization denial or unavailability", async () => {
    const denying = new PolicyManagementService({
      repository: new InMemoryPolicyRepository(),
      authorization: {
        async authorize() {
          throw new PolicyAuthorizationDenied();
        },
      },
      policyIds: { nextPolicyId: () => "unused-policy" },
      eventIds: { nextEventId: () => "unused-event" },
      clock: { now: () => new Date() },
    });
    await expect(denying.listPolicySummaries(actor)).rejects.toMatchObject({
      code: "AUTHORIZATION_DENIED",
    });

    const unavailable = new PolicyManagementService({
      repository: new InMemoryPolicyRepository(),
      authorization: {
        async authorize() {
          throw new PolicyAuthorizationUnavailable();
        },
      },
      policyIds: { nextPolicyId: () => "unused-policy" },
      eventIds: { nextEventId: () => "unused-event" },
      clock: { now: () => new Date() },
    });
    await expect(unavailable.listPolicySummaries(actor)).rejects.toMatchObject({
      code: "AUTHORIZATION_UNAVAILABLE",
    });
  });

  it("does not turn a repository failure into an empty page", async () => {
    const repository: PolicyRepository = {
      async transact() {
        throw new Error("database unavailable");
      },
    };
    const service = new PolicyManagementService({
      repository,
      authorization: new TestPolicyAuthorization(allowPermissions),
      policyIds: { nextPolicyId: () => "unused-policy" },
      eventIds: { nextEventId: () => "unused-event" },
      clock: { now: () => new Date() },
    });
    await expect(service.listPolicySummaries(actor)).rejects.toThrow(
      "database unavailable",
    );
  });

  it("creates a validated version-one draft and records its creation", async () => {
    const { service } = harness();
    const draft = await service.createPolicy(actor, policyInput());

    expect(draft.lifecycle).toMatchObject({
      state: "draft",
      versionNumber: 1,
      revision: 1,
      createdBy: actor.actorId,
    });
    expect(
      await service.listEvents(actor, draft.definition.policyId),
    ).toHaveLength(1);
    await expect(
      service.getActivePolicyForEvaluation(actor, draft.definition.policyId),
    ).rejects.toMatchObject({ code: "NO_ACTIVE_POLICY" });
  });

  it("enforces draft revisions and preserves immutable published versions", async () => {
    const { service } = harness();
    const { draft, active } = await createAndPublish(service);
    const versionTwo = await service.createVersion(
      actor,
      draft.definition.policyId,
      1,
      2,
    );
    const updated = await service.updateDraft(
      actor,
      draft.definition.policyId,
      2,
      1,
      3,
      policyInput("Updated draft"),
    );

    expect(updated.definition.name).toBe("Updated draft");
    await expect(
      service.updateDraft(
        actor,
        draft.definition.policyId,
        2,
        1,
        4,
        policyInput("Stale edit"),
      ),
    ).rejects.toMatchObject({ code: "CONFLICT" });
    await expect(
      service.updateDraft(
        actor,
        draft.definition.policyId,
        2,
        2,
        3,
        policyInput("Stale aggregate edit"),
      ),
    ).rejects.toMatchObject({ code: "CONFLICT" });
    expect(
      await service.getVersion(actor, draft.definition.policyId, 1),
    ).toEqual(active);
    expect(versionTwo.lifecycle.derivedFromVersion).toBe(1);
    await expect(
      service.updateDraft(
        actor,
        draft.definition.policyId,
        1,
        active.lifecycle.revision,
        4,
        policyInput("Published edit"),
      ),
    ).rejects.toMatchObject({ code: "INVALID_TRANSITION" });
  });

  it("lists policy versions with exclusive bounded keyset pagination", async () => {
    const { service } = harness();
    const draft = await service.createPolicy(actor, policyInput());
    await service.createVersion(actor, draft.definition.policyId, 1, 1);
    await service.createVersion(actor, draft.definition.policyId, 1, 2);

    const firstPage = await service.listVersionPage(
      actor,
      draft.definition.policyId,
      undefined,
      2,
    );
    const secondPage = await service.listVersionPage(
      actor,
      draft.definition.policyId,
      firstPage.nextAfterVersionNumber ?? undefined,
      2,
    );

    expect(
      firstPage.items.map((record) => record.lifecycle.versionNumber),
    ).toEqual([1, 2]);
    expect(firstPage.nextAfterVersionNumber).toBe(2);
    expect(
      secondPage.items.map((record) => record.lifecycle.versionNumber),
    ).toEqual([3]);
    expect(secondPage.nextAfterVersionNumber).toBeNull();
    await expect(
      service.listVersionPage(actor, draft.definition.policyId, 1, 1),
    ).resolves.toMatchObject({
      items: [{ lifecycle: { versionNumber: 2 } }],
    });
    await expect(
      service.listVersionPage(actor, "policy-missing"),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    for (const limit of [0, 101, 1.5, "1"]) {
      await expect(
        service.listVersionPage(
          actor,
          draft.definition.policyId,
          undefined,
          limit,
        ),
      ).rejects.toMatchObject({ code: "INVALID_INPUT" });
    }
    for (const cursor of [0, -1, 1.5, 2_147_483_648, "1"]) {
      await expect(
        service.listVersionPage(actor, draft.definition.policyId, cursor, 10),
      ).rejects.toMatchObject({ code: "INVALID_INPUT" });
    }
  });

  it("publishes one version and atomically supersedes the previous active version", async () => {
    const { service } = harness();
    const { draft } = await createAndPublish(service);
    const versionTwo = await service.createVersion(
      actor,
      draft.definition.policyId,
      1,
      2,
    );
    const activeTwo = await service.publish(
      actor,
      draft.definition.policyId,
      2,
      versionTwo.lifecycle.revision,
      3,
    );
    const versions = await service.listVersions(
      actor,
      draft.definition.policyId,
    );

    expect(activeTwo.lifecycle.state).toBe("active");
    expect(versions.map((version) => version.lifecycle.state)).toEqual([
      "superseded",
      "active",
    ]);
    expect(versions[0]?.definition.policyVersion).toBe("1");
    expect(versions[0]?.definition).toEqual(draft.definition);
    expect(
      (
        await service.getActivePolicyForEvaluation(
          actor,
          draft.definition.policyId,
        )
      ).status,
    ).toBe("active");
  });

  it("lists lifecycle events with exclusive tuple cursor pagination", async () => {
    const { service } = harness();
    const draft = await service.createPolicy(actor, policyInput());
    await service.createVersion(actor, draft.definition.policyId, 1, 1);
    const allEvents = await service.listEvents(
      actor,
      draft.definition.policyId,
    );

    const firstPage = await service.listEventPage(
      actor,
      draft.definition.policyId,
      undefined,
      1,
    );
    expect(firstPage.items).toEqual([allEvents[0]]);
    expect(firstPage.nextCursor).toEqual({
      timestamp: allEvents[0]!.timestamp,
      eventId: allEvents[0]!.eventId,
    });

    const secondPage = await service.listEventPage(
      actor,
      draft.definition.policyId,
      firstPage.nextCursor,
      1,
    );
    expect(secondPage.items).toEqual([allEvents[1]]);
    expect(secondPage.nextCursor).toBeNull();
    await expect(
      service.listEventPage(actor, draft.definition.policyId, {
        timestamp: "2099-01-01T00:00:00.000Z",
        eventId: "event-not-found",
      }),
    ).resolves.toEqual({ items: [], nextCursor: null });
    await expect(
      service.listEventPage(actor, "policy-missing"),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    for (const limit of [0, 101, 1.5, "1"]) {
      await expect(
        service.listEventPage(
          actor,
          draft.definition.policyId,
          undefined,
          limit,
        ),
      ).rejects.toMatchObject({ code: "INVALID_INPUT" });
    }
    for (const cursor of [
      { timestamp: "bad", eventId: "event-a" },
      { timestamp: allEvents[0]!.timestamp },
      { eventId: allEvents[0]!.eventId },
    ]) {
      await expect(
        service.listEventPage(actor, draft.definition.policyId, cursor),
      ).rejects.toMatchObject({ code: "INVALID_INPUT" });
    }
  });

  it("serializes competing publications so only one version becomes active", async () => {
    const { service } = harness();
    const draft = await service.createPolicy(actor, policyInput());
    const results = await Promise.allSettled([
      service.publish(actor, draft.definition.policyId, 1, 1, 1),
      service.publish(actor, draft.definition.policyId, 1, 1, 1),
    ]);

    expect(
      results.filter((result) => result.status === "fulfilled"),
    ).toHaveLength(1);
    expect(
      (await service.listVersions(actor, draft.definition.policyId)).filter(
        (version) => version.lifecycle.state === "active",
      ),
    ).toHaveLength(1);
  });

  it("rolls back by creating a monotonic draft and disabling removes active selection", async () => {
    const { service } = harness();
    const { draft } = await createAndPublish(service);
    const versionTwo = await service.createVersion(
      actor,
      draft.definition.policyId,
      1,
      2,
    );
    await service.publish(
      actor,
      draft.definition.policyId,
      2,
      versionTwo.lifecycle.revision,
      3,
    );
    const rollbackDraft = await service.rollback(
      actor,
      draft.definition.policyId,
      1,
      4,
      "ROLLBACK",
    );

    expect(rollbackDraft.lifecycle.versionNumber).toBe(3);
    expect(rollbackDraft.lifecycle.derivedFromVersion).toBe(1);
    expect(rollbackDraft.definition.name).toBe(draft.definition.name);
    const disabled = await service.disable(
      actor,
      draft.definition.policyId,
      2,
      2,
      5,
      "SECURITY_CONCERN",
    );
    expect(disabled.lifecycle.state).toBe("disabled");
    await expect(
      service.getActivePolicyForEvaluation(actor, draft.definition.policyId),
    ).rejects.toMatchObject({ code: "NO_ACTIVE_POLICY" });
    await expect(
      service.publish(actor, draft.definition.policyId, 2, 2, 6),
    ).rejects.toMatchObject({ code: "INVALID_TRANSITION" });
  });

  it("rejects unauthorized and cross-tenant operations without leaking policy existence", async () => {
    const { service, getLatestPolicyId } = harness(["policy:read"]);
    await expect(
      service.createPolicy(actor, policyInput()),
    ).rejects.toMatchObject({
      code: "AUTHORIZATION_DENIED",
    });
    expect(await service.listEvents(actor, getLatestPolicyId())).toHaveLength(
      1,
    );
    await expect(
      service.getVersion(actor, getLatestPolicyId(), 1),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
    await expect(
      service.getVersion(
        { ...actor, tenantId: "tenant-2" },
        getLatestPolicyId(),
        1,
      ),
    ).rejects.toMatchObject({ code: "NOT_FOUND" });
  });

  it("denies edits, publication, disable, and rollback without the matching permission", async () => {
    const repository = new InMemoryPolicyRepository();
    const setup = harness(allowPermissions, repository);
    const { active } = await createAndPublish(setup.service);
    const permissions: Array<{
      permission: PolicyPermission;
      operation: (service: PolicyManagementService) => Promise<unknown>;
    }> = [
      {
        permission: "policy:edit",
        operation: (service) =>
          service.updateDraft(
            actor,
            active.definition.policyId,
            1,
            active.lifecycle.revision,
            2,
            policyInput(),
          ),
      },
      {
        permission: "policy:publish",
        operation: (service) =>
          service.publish(
            actor,
            active.definition.policyId,
            1,
            active.lifecycle.revision,
            2,
          ),
      },
      {
        permission: "policy:disable",
        operation: (service) =>
          service.disable(
            actor,
            active.definition.policyId,
            1,
            active.lifecycle.revision,
            2,
            "SECURITY_CONCERN",
          ),
      },
      {
        permission: "policy:rollback",
        operation: (service) =>
          service.rollback(actor, active.definition.policyId, 1, 2, "ROLLBACK"),
      },
    ];

    for (const { permission, operation } of permissions) {
      const denied = harness(
        allowPermissions.filter((allowed) => allowed !== permission),
        repository,
      );
      await expect(operation(denied.service)).rejects.toMatchObject({
        code: "AUTHORIZATION_DENIED",
      });
    }

    expect(
      (await setup.service.getVersion(actor, active.definition.policyId, 1))
        .lifecycle.state,
    ).toBe("active");
  });

  it("rolls back state changes when lifecycle event persistence fails", async () => {
    const repository = new InMemoryPolicyRepository();
    const { service } = harness(allowPermissions, repository);
    const draft = await service.createPolicy(actor, policyInput());
    repository.failNextEventWrite();

    await expect(
      service.publish(actor, draft.definition.policyId, 1, 1, 1),
    ).rejects.toThrow("Injected lifecycle event persistence failure");
    expect(
      (await service.getVersion(actor, draft.definition.policyId, 1)).lifecycle
        .state,
    ).toBe("draft");
    expect(
      await service.listEvents(actor, draft.definition.policyId),
    ).toHaveLength(1);
  });

  it("validates the full policy before accepting a draft", async () => {
    const { service } = harness();
    await expect(
      service.createPolicy(actor, {
        ...policyInput(),
        unexpected: true,
      }),
    ).rejects.toMatchObject({ code: "INVALID_INPUT" });
    await expect(
      service.createPolicy(actor, {
        name: "Unrestricted",
        rules: [
          {
            ruleId: "unsafe-allow",
            effect: "ALLOW",
            priority: 0,
            match: {},
          },
        ],
      }),
    ).rejects.toMatchObject({ code: "INVALID_POLICY" });
  });
});
