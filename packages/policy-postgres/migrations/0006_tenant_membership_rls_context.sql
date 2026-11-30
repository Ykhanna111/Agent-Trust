DROP POLICY memberships_tenant_administration_scope ON tenant_memberships;

CREATE POLICY memberships_tenant_administration_scope ON tenant_memberships
  USING (
    identity_id = current_setting('agenttrust.identity_id', true)
  )
  WITH CHECK (
    tenant_id = current_setting('agenttrust.tenant_id', true)
  );
