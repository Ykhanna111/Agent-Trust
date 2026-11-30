import type { PolicyPermission } from "@agenttrust/policy-management";
import type { TenantRole } from "./model.js";
import type { TenantPermission } from "./model.js";

const allPolicyPermissions: readonly PolicyPermission[] = [
  "policy:create",
  "policy:read",
  "policy:edit",
  "policy:publish",
  "policy:disable",
  "policy:rollback",
];

export const ROLE_PERMISSIONS: Readonly<
  Record<TenantRole, readonly (PolicyPermission | TenantPermission)[]>
> = Object.freeze({
  owner: [
    ...allPolicyPermissions,
    "tenant:read",
    "membership:read",
    "membership:create",
    "membership:update",
    "membership:suspend",
    "membership:revoke",
  ],
  admin: [
    ...allPolicyPermissions,
    "tenant:read",
    "membership:read",
    "membership:create",
    "membership:update",
    "membership:suspend",
    "membership:revoke",
  ],
  policy_manager: [...allPolicyPermissions, "tenant:read"],
  developer: ["policy:read", "policy:create", "policy:edit", "tenant:read"],
  auditor: ["policy:read", "tenant:read", "membership:read"],
  viewer: ["policy:read", "tenant:read"],
});

export function isTenantRole(value: string): value is TenantRole {
  return Object.hasOwn(ROLE_PERMISSIONS, value);
}

export function roleAllows(
  role: TenantRole,
  permission: PolicyPermission | TenantPermission,
): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}
