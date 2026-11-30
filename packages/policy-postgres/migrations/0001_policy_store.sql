CREATE TABLE policies (
  tenant_id text NOT NULL
    CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  policy_id text NOT NULL
    CHECK (policy_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  aggregate_revision integer NOT NULL CHECK (aggregate_revision >= 1),
  created_by text NOT NULL
    CHECK (created_by ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, policy_id)
);

CREATE TABLE policy_versions (
  tenant_id text NOT NULL,
  policy_id text NOT NULL,
  version_number integer NOT NULL CHECK (version_number >= 1),
  definition jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object'),
  lifecycle_state text NOT NULL
    CHECK (lifecycle_state IN ('draft', 'active', 'superseded', 'disabled')),
  revision integer NOT NULL CHECK (revision >= 1),
  created_by text NOT NULL
    CHECK (created_by ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  last_modified_by text NOT NULL
    CHECK (last_modified_by ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  created_at timestamptz NOT NULL,
  last_modified_at timestamptz NOT NULL,
  published_at timestamptz,
  superseded_at timestamptz,
  disabled_at timestamptz,
  publication_reason text
    CHECK (publication_reason IS NULL OR publication_reason IN (
      'ADMINISTRATIVE_REQUEST', 'POLICY_REPLACED', 'SECURITY_CONCERN', 'ROLLBACK'
    )),
  disable_reason text
    CHECK (disable_reason IS NULL OR disable_reason IN (
      'ADMINISTRATIVE_REQUEST', 'POLICY_REPLACED', 'SECURITY_CONCERN', 'ROLLBACK'
    )),
  previous_active_version integer,
  superseded_by_version integer,
  derived_from_version integer,
  PRIMARY KEY (tenant_id, policy_id, version_number),
  FOREIGN KEY (tenant_id, policy_id)
    REFERENCES policies (tenant_id, policy_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, policy_id, previous_active_version)
    REFERENCES policy_versions (tenant_id, policy_id, version_number)
    DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id, policy_id, superseded_by_version)
    REFERENCES policy_versions (tenant_id, policy_id, version_number)
    DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id, policy_id, derived_from_version)
    REFERENCES policy_versions (tenant_id, policy_id, version_number)
    DEFERRABLE INITIALLY DEFERRED,
  CHECK (definition ->> 'tenantId' IS NOT NULL AND definition ->> 'tenantId' = tenant_id),
  CHECK (definition ->> 'policyId' IS NOT NULL AND definition ->> 'policyId' = policy_id),
  CHECK (definition ->> 'policyVersion' IS NOT NULL AND definition ->> 'policyVersion' = version_number::text),
  CHECK (
    (lifecycle_state = 'draft' AND published_at IS NULL
      AND superseded_at IS NULL AND disabled_at IS NULL
      AND disable_reason IS NULL AND superseded_by_version IS NULL)
    OR (lifecycle_state = 'active' AND published_at IS NOT NULL
      AND superseded_at IS NULL AND disabled_at IS NULL
      AND disable_reason IS NULL AND superseded_by_version IS NULL)
    OR (lifecycle_state = 'superseded' AND published_at IS NOT NULL
      AND superseded_at IS NOT NULL AND superseded_by_version IS NOT NULL
      AND disabled_at IS NULL AND disable_reason IS NULL)
    OR (lifecycle_state = 'disabled' AND published_at IS NOT NULL
      AND disabled_at IS NOT NULL AND disable_reason IS NOT NULL
      AND superseded_at IS NULL AND superseded_by_version IS NULL)
  ),
  CHECK ((version_number = 1 AND derived_from_version IS NULL)
    OR (version_number > 1 AND derived_from_version IS NOT NULL))
);

CREATE UNIQUE INDEX policy_versions_one_active_per_policy
  ON policy_versions (tenant_id, policy_id)
  WHERE lifecycle_state = 'active';

CREATE TABLE policy_lifecycle_events (
  event_id text PRIMARY KEY
    CHECK (event_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  tenant_id text NOT NULL
    CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  policy_id text NOT NULL
    CHECK (policy_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  version_number integer NOT NULL CHECK (version_number >= 1),
  actor_id text NOT NULL
    CHECK (actor_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  action text NOT NULL CHECK (action IN (
    'POLICY_CREATED', 'DRAFT_MODIFIED', 'VERSION_CREATED',
    'POLICY_PUBLISHED', 'VERSION_ACTIVATED', 'VERSION_SUPERSEDED',
    'POLICY_DISABLED', 'ROLLBACK_DRAFT_CREATED', 'AUTHORIZATION_FAILED'
  )),
  event_timestamp timestamptz NOT NULL,
  outcome text NOT NULL CHECK (outcome IN ('SUCCEEDED', 'DENIED', 'FAILED')),
  revision integer CHECK (revision IS NULL OR revision >= 1),
  aggregate_revision integer CHECK (aggregate_revision IS NULL OR aggregate_revision >= 1),
  related_version_number integer
    CHECK (related_version_number IS NULL OR related_version_number >= 1),
  reason_code text NOT NULL CHECK (reason_code IN (
    'CREATED', 'DRAFT_UPDATED', 'VERSION_CREATED', 'PUBLISHED', 'ACTIVATED',
    'SUPERSEDED', 'DISABLED', 'ROLLBACK_DRAFT_CREATED',
    'AUTHORIZATION_DENIED', 'AUTHORIZATION_UNAVAILABLE'
  )),
  referenced_policy_id text GENERATED ALWAYS AS (
    CASE WHEN outcome = 'SUCCEEDED' THEN policy_id END
  ) STORED,
  referenced_version_number integer GENERATED ALWAYS AS (
    CASE WHEN outcome = 'SUCCEEDED' THEN version_number END
  ) STORED,
  FOREIGN KEY (tenant_id, referenced_policy_id, referenced_version_number)
    REFERENCES policy_versions (tenant_id, policy_id, version_number)
    DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX policy_lifecycle_events_tenant_policy_time
  ON policy_lifecycle_events (tenant_id, policy_id, event_timestamp, event_id);

CREATE FUNCTION agenttrust_policy_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'policy aggregates cannot be deleted'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
    OR NEW.created_by IS DISTINCT FROM OLD.created_by
    OR NEW.created_at IS DISTINCT FROM OLD.created_at
    OR NEW.aggregate_revision <> OLD.aggregate_revision + 1 THEN
    RAISE EXCEPTION 'invalid policy aggregate update'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER policies_guard_update
  BEFORE UPDATE OR DELETE ON policies
  FOR EACH ROW EXECUTE FUNCTION agenttrust_policy_guard();

CREATE FUNCTION agenttrust_policy_version_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  highest_version integer;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'policy versions cannot be deleted'
      USING ERRCODE = '23514';
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.lifecycle_state <> 'draft' THEN
      RAISE EXCEPTION 'new policy versions must be drafts'
        USING ERRCODE = '23514';
    END IF;
    IF NEW.revision <> 1 THEN
      RAISE EXCEPTION 'new policy versions must start at revision one'
        USING ERRCODE = '23514';
    END IF;
    PERFORM 1 FROM policies
      WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id
      FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'policy aggregate not found'
        USING ERRCODE = '23503';
    END IF;
    SELECT COALESCE(MAX(version_number), 0) INTO highest_version
      FROM policy_versions
      WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id;
    IF NEW.version_number <> highest_version + 1 THEN
      RAISE EXCEPTION 'policy version is not the next sequence'
        USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
    OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
    OR NEW.version_number IS DISTINCT FROM OLD.version_number
    OR NEW.created_by IS DISTINCT FROM OLD.created_by
    OR NEW.created_at IS DISTINCT FROM OLD.created_at
    OR NEW.derived_from_version IS DISTINCT FROM OLD.derived_from_version
    OR NEW.revision <> OLD.revision + 1 THEN
    RAISE EXCEPTION 'invalid policy version update'
      USING ERRCODE = '23514';
  END IF;

  IF (OLD.lifecycle_state <> 'draft' OR NEW.lifecycle_state <> 'draft')
    AND NEW.definition IS DISTINCT FROM OLD.definition THEN
    RAISE EXCEPTION 'published policy definitions are immutable'
      USING ERRCODE = '23514';
  END IF;

  IF NOT (
    (OLD.lifecycle_state = 'draft' AND NEW.lifecycle_state IN ('draft', 'active'))
    OR (OLD.lifecycle_state = 'active' AND NEW.lifecycle_state IN ('superseded', 'disabled'))
  ) THEN
    RAISE EXCEPTION 'invalid policy lifecycle transition'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER policy_versions_guard
  BEFORE INSERT OR UPDATE OR DELETE ON policy_versions
  FOR EACH ROW EXECUTE FUNCTION agenttrust_policy_version_guard();

CREATE FUNCTION agenttrust_policy_event_guard()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'policy lifecycle events are append-only'
    USING ERRCODE = '23514';
END;
$$;

CREATE TRIGGER policy_events_no_update
  BEFORE UPDATE OR DELETE ON policy_lifecycle_events
  FOR EACH ROW EXECUTE FUNCTION agenttrust_policy_event_guard();

CREATE FUNCTION agenttrust_require_policy_event()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  required_action text;
BEGIN
  IF TG_TABLE_NAME = 'policies' THEN
    IF NOT EXISTS (
      SELECT 1 FROM policy_lifecycle_events
      WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id
        AND version_number = 1 AND revision = 1
        AND action = 'POLICY_CREATED' AND outcome = 'SUCCEEDED'
    ) THEN
      RAISE EXCEPTION 'policy creation lifecycle event is required'
        USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
  END IF;

  IF TG_OP = 'INSERT' THEN
    required_action := CASE WHEN NEW.version_number = 1
      THEN 'POLICY_CREATED' ELSE 'VERSION_CREATED' END;
    IF NOT EXISTS (
      SELECT 1 FROM policy_lifecycle_events
      WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id
        AND version_number = NEW.version_number
        AND revision = NEW.revision
        AND action = required_action AND outcome = 'SUCCEEDED'
    ) THEN
      RAISE EXCEPTION 'policy version lifecycle event is required'
        USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
  END IF;

  IF OLD.lifecycle_state = 'draft' AND NEW.lifecycle_state = 'draft' THEN
    required_action := 'DRAFT_MODIFIED';
  ELSIF OLD.lifecycle_state = 'draft' AND NEW.lifecycle_state = 'active' THEN
    IF NOT EXISTS (
      SELECT 1 FROM policy_lifecycle_events
      WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id
        AND version_number = NEW.version_number
        AND revision = NEW.revision
        AND action = 'VERSION_ACTIVATED' AND outcome = 'SUCCEEDED'
    ) THEN
      RAISE EXCEPTION 'policy activation lifecycle event is required'
        USING ERRCODE = '23514';
    END IF;
    required_action := 'POLICY_PUBLISHED';
  ELSIF OLD.lifecycle_state = 'active' AND NEW.lifecycle_state = 'superseded' THEN
    required_action := 'VERSION_SUPERSEDED';
  ELSE
    required_action := 'POLICY_DISABLED';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM policy_lifecycle_events
    WHERE tenant_id = NEW.tenant_id AND policy_id = NEW.policy_id
      AND version_number = NEW.version_number
      AND revision = NEW.revision
      AND action = required_action AND outcome = 'SUCCEEDED'
  ) THEN
    RAISE EXCEPTION 'policy lifecycle event is required'
      USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER policies_require_created_event
  AFTER INSERT ON policies DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION agenttrust_require_policy_event();

CREATE CONSTRAINT TRIGGER policy_versions_require_event
  AFTER INSERT OR UPDATE ON policy_versions DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION agenttrust_require_policy_event();

ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;
CREATE POLICY policies_tenant_isolation ON policies
  USING (tenant_id = current_setting('agenttrust.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('agenttrust.tenant_id', true));

ALTER TABLE policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_versions_tenant_isolation ON policy_versions
  USING (tenant_id = current_setting('agenttrust.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('agenttrust.tenant_id', true));

ALTER TABLE policy_lifecycle_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_lifecycle_events FORCE ROW LEVEL SECURITY;
CREATE POLICY policy_events_tenant_isolation ON policy_lifecycle_events
  USING (tenant_id = current_setting('agenttrust.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('agenttrust.tenant_id', true));
