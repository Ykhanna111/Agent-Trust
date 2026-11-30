import { describe, expect, it } from "vitest";
import { PolicyManagementService, type PolicyPermission } from "./index.js";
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
