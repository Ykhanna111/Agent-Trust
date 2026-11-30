import { PolicyAuthorizationDenied } from "../errors.js";
import type {
  PolicyAuthorizationPort,
  PolicyAuthorizationRequest,
} from "../ports.js";
import type { PolicyActorContext, PolicyPermission } from "../schema.js";

export class TestPolicyAuthorization implements PolicyAuthorizationPort {
  constructor(private readonly allowedPermissions: PolicyPermission[]) {}

  async authorize(
    actor: PolicyActorContext,
    request: PolicyAuthorizationRequest,
  ): Promise<void> {
    if (
      actor.tenantId !== request.tenantId ||
      !this.allowedPermissions.includes(request.permission)
    ) {
      throw new PolicyAuthorizationDenied();
    }
  }
}
