ALTER TABLE tenants
  ADD COLUMN display_name text,
  ADD COLUMN description text,
  ADD COLUMN updated_at timestamptz;

UPDATE tenants
SET display_name = tenant_id,
    updated_at = created_at
WHERE display_name IS NULL;

ALTER TABLE tenants
  ALTER COLUMN display_name SET NOT NULL,
  ALTER COLUMN updated_at SET NOT NULL,
  ADD CONSTRAINT tenants_display_name_valid
    CHECK (length(display_name) BETWEEN 2 AND 100),
  ADD CONSTRAINT tenants_description_valid
    CHECK (description IS NULL OR length(description) <= 500);

CREATE TABLE tenant_lifecycle_events (
  event_id text PRIMARY KEY
    CHECK (event_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  tenant_id text NOT NULL REFERENCES tenants (tenant_id) ON DELETE RESTRICT,
  actor_identity_id text NOT NULL REFERENCES external_identities (identity_id) ON DELETE RESTRICT,
  target_identity_id text REFERENCES external_identities (identity_id) ON DELETE RESTRICT,
  event_type text NOT NULL CHECK (event_type IN (
    'TENANT_CREATED',
    'MEMBERSHIP_CREATED',
    'MEMBERSHIP_ROLE_CHANGED',
    'MEMBERSHIP_SUSPENDED',
    'MEMBERSHIP_REACTIVATED',
    'MEMBERSHIP_REVOKED',
    'MEMBERSHIP_ADMINISTRATION_DENIED'
  )),
  outcome text NOT NULL CHECK (outcome IN ('succeeded', 'denied')),
  reason_code text CHECK (
    reason_code IS NULL OR (length(reason_code) BETWEEN 1 AND 64)
  ),
  revision integer CHECK (revision IS NULL OR revision >= 1),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX tenant_lifecycle_events_tenant_recorded
  ON tenant_lifecycle_events (tenant_id, recorded_at DESC);

ALTER TABLE tenant_lifecycle_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_lifecycle_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_events_active_membership_scope ON tenant_lifecycle_events
  USING (
    EXISTS (
      SELECT 1 FROM tenant_memberships m
      WHERE m.tenant_id = tenant_lifecycle_events.tenant_id
        AND m.identity_id = current_setting('agenttrust.identity_id', true)
        AND m.status = 'active'
    )
  )
  WITH CHECK (
    current_setting('agenttrust.tenant_onboarding', true)
      = tenant_lifecycle_events.tenant_id
    OR EXISTS (
      SELECT 1 FROM tenant_memberships m
      WHERE m.tenant_id = tenant_lifecycle_events.tenant_id
        AND m.identity_id = current_setting('agenttrust.identity_id', true)
        AND m.status = 'active'
    )
  );

DROP POLICY memberships_self_scope ON tenant_memberships;

CREATE POLICY memberships_tenant_administration_scope ON tenant_memberships
  USING (
    identity_id = current_setting('agenttrust.identity_id', true)
    OR (
      tenant_id = current_setting('agenttrust.tenant_id', true)
      AND current_setting('agenttrust.membership_role', true)
        IN ('owner', 'admin', 'auditor')
    )
  )
  WITH CHECK (
    tenant_id = current_setting('agenttrust.tenant_id', true)
    AND current_setting('agenttrust.membership_role', true)
      IN ('owner', 'admin')
    OR (
      current_setting('agenttrust.tenant_onboarding', true)
        = tenant_memberships.tenant_id
      AND tenant_memberships.identity_id
        = current_setting('agenttrust.identity_id', true)
      AND tenant_memberships.role = 'owner'
    )
  );

DROP POLICY IF EXISTS tenants_insert_scope ON tenants;
CREATE POLICY tenants_insert_scope ON tenants
  FOR INSERT
  WITH CHECK (
    COALESCE(current_setting('agenttrust.identity_id', true), '') <> ''
  );

CREATE FUNCTION agenttrust_membership_owner_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.role = 'owner' AND NEW.identity_id <> NEW.created_by_identity_id THEN
    RAISE EXCEPTION 'owner role cannot be assigned by another identity'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.role = 'owner' AND EXISTS (
    SELECT 1 FROM tenant_memberships m
    WHERE m.tenant_id = NEW.tenant_id
      AND m.role = 'owner'
      AND m.status IN ('active', 'suspended')
      AND (TG_OP = 'INSERT' OR m.identity_id <> NEW.identity_id)
  ) THEN
    RAISE EXCEPTION 'tenant already has an owner'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.identity_id = NEW.created_by_identity_id
     AND NEW.role IN ('admin', 'policy_manager', 'developer', 'auditor', 'viewer') THEN
    RAISE EXCEPTION 'A user cannot self-provision a membership'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER tenant_membership_owner_guard
  BEFORE INSERT OR UPDATE ON tenant_memberships
  FOR EACH ROW EXECUTE FUNCTION agenttrust_membership_owner_guard();
