CREATE FUNCTION agenttrust_tenant_insert_defaults()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.display_name IS NULL THEN
    NEW.display_name := NEW.tenant_id;
  END IF;
  IF NEW.updated_at IS NULL THEN
    NEW.updated_at := COALESCE(NEW.created_at, clock_timestamp());
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER tenant_insert_defaults
  BEFORE INSERT ON tenants
  FOR EACH ROW EXECUTE FUNCTION agenttrust_tenant_insert_defaults();
