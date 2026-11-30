CREATE TABLE tenants (
  tenant_id text PRIMARY KEY
    CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  status text NOT NULL CHECK (status IN ('active', 'inactive')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO tenants (tenant_id, status)
SELECT DISTINCT tenant_id, 'active' FROM policies
ON CONFLICT (tenant_id) DO NOTHING;

ALTER TABLE policies
  ADD CONSTRAINT policies_tenant_fk
  FOREIGN KEY (tenant_id) REFERENCES tenants (tenant_id) ON DELETE RESTRICT;

CREATE TABLE external_identities (
  identity_id text PRIMARY KEY
    CHECK (identity_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 2048),
  subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
  status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  UNIQUE (issuer, subject)
);

CREATE TABLE tenant_memberships (
  tenant_id text NOT NULL
    REFERENCES tenants (tenant_id) ON DELETE RESTRICT,
  identity_id text NOT NULL
    REFERENCES external_identities (identity_id) ON DELETE RESTRICT,
  role text NOT NULL CHECK (role IN (
    'owner', 'admin', 'policy_manager', 'developer', 'auditor', 'viewer'
  )),
  status text NOT NULL CHECK (status IN ('active', 'suspended', 'revoked')),
  revision integer NOT NULL CHECK (revision >= 1),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  created_by_identity_id text
    REFERENCES external_identities (identity_id) ON DELETE RESTRICT,
  PRIMARY KEY (tenant_id, identity_id)
);

CREATE INDEX tenant_memberships_identity_status
  ON tenant_memberships (identity_id, status, tenant_id);

ALTER TABLE external_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE external_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY identities_external_subject_scope ON external_identities
  USING (
    (issuer = current_setting('agenttrust.external_issuer', true)
      AND subject = current_setting('agenttrust.external_subject', true))
    OR identity_id = current_setting('agenttrust.identity_id', true)
  )
  WITH CHECK (
    issuer = current_setting('agenttrust.external_issuer', true)
    AND subject = current_setting('agenttrust.external_subject', true)
  );

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenants_active_membership_scope ON tenants
  USING (
    EXISTS (
      SELECT 1 FROM tenant_memberships m
      WHERE m.tenant_id = tenants.tenant_id
        AND m.identity_id = current_setting('agenttrust.identity_id', true)
        AND m.status = 'active'
    )
  );

ALTER TABLE tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY memberships_self_scope ON tenant_memberships
  USING (
    identity_id = current_setting('agenttrust.identity_id', true)
  )
  WITH CHECK (
    identity_id = current_setting('agenttrust.identity_id', true)
  );
