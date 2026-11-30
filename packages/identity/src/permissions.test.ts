import { describe, expect, it } from "vitest";
import { ROLE_PERMISSIONS, roleAllows } from "./permissions.js";

describe("tenant role permissions", () => {
  it("defines every role against the complete policy permission vocabulary", () => {
    const permissions = [
      "policy:create",
      "policy:read",
      "policy:edit",
      "policy:publish",
      "policy:disable",
      "policy:rollback",
    ] as const;
    const tenantPermissions = [
      "tenant:read",
      "membership:read",
      "membership:create",
      "membership:update",
      "membership:suspend",
      "membership:revoke",
    ] as const;
    const expected = {
      owner: [...permissions, ...tenantPermissions],
      admin: [...permissions, ...tenantPermissions],
      policy_manager: [...permissions, "tenant:read"],
      developer: ["policy:create", "policy:read", "policy:edit", "tenant:read"],
      auditor: ["policy:read", "tenant:read", "membership:read"],
      viewer: ["policy:read", "tenant:read"],
    };

    expect(Object.keys(ROLE_PERMISSIONS).sort()).toEqual(
      Object.keys(expected).sort(),
    );
    for (const [role, grants] of Object.entries(expected)) {
      for (const permission of [
        ...permissions,
        ...tenantPermissions,
      ] as const) {
        expect(
          roleAllows(role as keyof typeof ROLE_PERMISSIONS, permission),
        ).toBe(grants.includes(permission));
      }
    }
  });
});
