import {
  PolicyAuthorizationDenied,
  PolicyAuthorizationUnavailable,
  type PolicyAuthorizationPort,
  type PolicyAuthorizationRequest,
  type PolicyAuthorizationTransaction,
} from "@agenttrust/policy-management";
import type { PolicyActorContext } from "@agenttrust/policy-management";
import type { VerifiedPrincipal } from "./model.js";
import { isTenantRole, roleAllows } from "./permissions.js";

export function createPolicyActorContext(
  principal: VerifiedPrincipal,
  tenantId: string,
): PolicyActorContext {
  if (!principal.identityId || !tenantId) throw new PolicyAuthorizationDenied();
  return { actorId: principal.identityId, tenantId };
}

export class MembershipPolicyAuthorization implements PolicyAuthorizationPort {
  async authorize(
    actor: PolicyActorContext,
    request: PolicyAuthorizationRequest,
    transaction?: PolicyAuthorizationTransaction,
  ): Promise<void> {
    if (
      transaction === undefined ||
      actor.actorId.length === 0 ||
      actor.tenantId !== request.tenantId
    ) {
      throw new PolicyAuthorizationUnavailable();
    }
    let membership;
    try {
      membership = await transaction.getActiveMembershipForAuthorization(
        actor.actorId,
        actor.tenantId,
      );
    } catch {
      throw new PolicyAuthorizationUnavailable();
    }
    if (
      membership === undefined ||
      !isTenantRole(membership.role) ||
      !roleAllows(membership.role, request.permission)
    ) {
      throw new PolicyAuthorizationDenied();
    }
  }
}
