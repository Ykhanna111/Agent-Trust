CREATE TABLE policy_create_idempotency (
  tenant_id text NOT NULL
    REFERENCES tenants (tenant_id) ON DELETE RESTRICT,
  identity_id text NOT NULL
    REFERENCES external_identities (identity_id) ON DELETE RESTRICT,
  operation text NOT NULL DEFAULT 'policy.create'
    CHECK (operation = 'policy.create'),
  operation_version smallint NOT NULL DEFAULT 1
    CHECK (operation_version = 1),
  key_fingerprint text NOT NULL
    CHECK (key_fingerprint ~ '^v1:[0-9a-f]{64}$'),
  request_digest text NOT NULL
    CHECK (request_digest ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
  hmac_key_id text NOT NULL
    CHECK (hmac_key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  state text NOT NULL CHECK (state IN ('PENDING', 'COMPLETED')),
  policy_id text
    CHECK (policy_id IS NULL OR policy_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  policy_version integer
    CHECK (policy_version IS NULL OR policy_version = 1),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  completed_at timestamptz,
  PRIMARY KEY (
    tenant_id,
    identity_id,
    operation,
    operation_version,
    key_fingerprint
  ),
  FOREIGN KEY (tenant_id, policy_id, policy_version)
    REFERENCES policy_versions (tenant_id, policy_id, version_number)
    ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
  CHECK (
    (state = 'PENDING' AND policy_id IS NULL
      AND policy_version IS NULL AND completed_at IS NULL)
    OR
    (state = 'COMPLETED' AND policy_id IS NOT NULL
      AND policy_version = 1 AND completed_at IS NOT NULL
      AND completed_at >= created_at)
  )
);

CREATE INDEX policy_create_idempotency_identity_fk
  ON policy_create_idempotency (identity_id);

CREATE INDEX policy_create_idempotency_policy_fk
  ON policy_create_idempotency (tenant_id, policy_id, policy_version)
  WHERE state = 'COMPLETED';

ALTER TABLE policy_create_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_create_idempotency FORCE ROW LEVEL SECURITY;

CREATE POLICY policy_create_idempotency_tenant_identity_scope
  ON policy_create_idempotency
  USING (
    tenant_id = NULLIF(current_setting('agenttrust.tenant_id', true), '')
    AND identity_id = NULLIF(current_setting('agenttrust.identity_id', true), '')
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('agenttrust.tenant_id', true), '')
    AND identity_id = NULLIF(current_setting('agenttrust.identity_id', true), '')
  );

CREATE FUNCTION agenttrust_policy_create_idempotency_write_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.state <> 'PENDING' THEN
      RAISE EXCEPTION 'policy idempotency records must be reserved first'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'policy idempotency records cannot be deleted'
      USING ERRCODE = '23514';
  END IF;

  IF OLD.state <> 'PENDING'
    OR NEW.state <> 'COMPLETED'
    OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.identity_id IS DISTINCT FROM OLD.identity_id
    OR NEW.operation IS DISTINCT FROM OLD.operation
    OR NEW.operation_version IS DISTINCT FROM OLD.operation_version
    OR NEW.key_fingerprint IS DISTINCT FROM OLD.key_fingerprint
    OR NEW.request_digest IS DISTINCT FROM OLD.request_digest
    OR NEW.hmac_key_id IS DISTINCT FROM OLD.hmac_key_id
    OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'invalid policy idempotency record transition'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER policy_create_idempotency_write_guard
  BEFORE INSERT OR UPDATE OR DELETE ON policy_create_idempotency
  FOR EACH ROW EXECUTE FUNCTION agenttrust_policy_create_idempotency_write_guard();

CREATE FUNCTION agenttrust_policy_create_idempotency_completed_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM policy_create_idempotency
    WHERE tenant_id = NEW.tenant_id
      AND identity_id = NEW.identity_id
      AND operation = NEW.operation
      AND operation_version = NEW.operation_version
      AND key_fingerprint = NEW.key_fingerprint
      AND state = 'COMPLETED'
  ) THEN
    RAISE EXCEPTION 'policy idempotency reservation must complete before commit'
      USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER policy_create_idempotency_must_complete
  AFTER INSERT OR UPDATE ON policy_create_idempotency
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION agenttrust_policy_create_idempotency_completed_guard();
