ALTER TABLE external_identities
  ADD COLUMN lock_marker boolean NOT NULL DEFAULT false;
ALTER TABLE tenants
  ADD COLUMN lock_marker boolean NOT NULL DEFAULT false;
ALTER TABLE tenant_memberships
  ADD COLUMN lock_marker boolean NOT NULL DEFAULT false;

CREATE FUNCTION agenttrust_lock_marker_immutable()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.lock_marker IS DISTINCT FROM OLD.lock_marker THEN
    RAISE EXCEPTION 'authorization lock marker is immutable'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER external_identities_lock_marker_guard
  BEFORE UPDATE ON external_identities
  FOR EACH ROW EXECUTE FUNCTION agenttrust_lock_marker_immutable();

CREATE TRIGGER tenants_lock_marker_guard
  BEFORE UPDATE ON tenants
  FOR EACH ROW EXECUTE FUNCTION agenttrust_lock_marker_immutable();

CREATE TRIGGER tenant_memberships_lock_marker_guard
  BEFORE UPDATE ON tenant_memberships
  FOR EACH ROW EXECUTE FUNCTION agenttrust_lock_marker_immutable();
