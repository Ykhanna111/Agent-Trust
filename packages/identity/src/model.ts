export type ExternalIdentity = {
  issuer: string;
  subject: string;
  issuedAt: number;
  expiresAt: number;
};

export type TenantRole =
  "owner" | "admin" | "policy_manager" | "developer" | "auditor" | "viewer";

export type ActiveTenantMembership = {
  tenantId: string;
  role: TenantRole;
  status: "active";
};

export type VerifiedPrincipal = {
  identityId: string;
  issuer: string;
  subject: string;
  issuedAt: number;
  expiresAt: number;
  authenticationMethod: "oidc-bearer-jwt";
  memberships: ActiveTenantMembership[];
};

export type TenantPermission =
  | "tenant:read"
  | "membership:read"
  | "membership:create"
  | "membership:update"
  | "membership:suspend"
  | "membership:revoke";

export type TenantRepresentation = {
  tenantId: string;
  displayName: string;
  description: string | null;
  status: "active" | "inactive";
};

export type TenantMembershipRepresentation = {
  tenantId: string;
  identityId: string;
  role: TenantRole;
  status: "active" | "suspended" | "revoked";
  revision: number;
};

export interface IdentityRepository {
  resolveVerifiedExternalIdentity(
    identity: ExternalIdentity,
  ): Promise<VerifiedPrincipal>;
}

export interface AccessTokenVerifier {
  verify(token: string): Promise<ExternalIdentity>;
}

export interface IdentityAuthenticator {
  authenticateAuthorizationHeader(
    authorizationHeader: string | undefined,
  ): Promise<VerifiedPrincipal>;
}
