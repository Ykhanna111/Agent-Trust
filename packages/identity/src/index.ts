export { parseAuthenticationConfig } from "./config.js";
export type { AuthenticationConfig } from "./config.js";
export { AuthenticationConfigurationError } from "./config.js";
export { AuthenticationRejected, AuthenticationUnavailable } from "./errors.js";
export {
  createPolicyActorContext,
  MembershipPolicyAuthorization,
} from "./authorization.js";
export { createJwtAccessTokenVerifier } from "./jwt.js";
export { isTenantRole, ROLE_PERMISSIONS, roleAllows } from "./permissions.js";
export { createIdentityAuthenticator } from "./service.js";
export type {
  AccessTokenVerifier,
  ActiveTenantMembership,
  ExternalIdentity,
  IdentityAuthenticator,
  IdentityRepository,
  TenantMembershipRepresentation,
  TenantPermission,
  TenantRepresentation,
  TenantRole,
  VerifiedPrincipal,
} from "./model.js";
