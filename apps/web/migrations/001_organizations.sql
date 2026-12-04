BEGIN;
CREATE SCHEMA IF NOT EXISTS org AUTHORIZATION infilink_migrator;
GRANT USAGE, CREATE ON SCHEMA org TO infilink_web;

CREATE TABLE IF NOT EXISTS org.organizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (length(trim(name)) BETWEEN 2 AND 120),
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(slug) BETWEEN 3 AND 63),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'closed')),
  created_by_subject text NOT NULL CHECK (length(created_by_subject) BETWEEN 1 AND 255),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS org.organization_memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES org.organizations(id) ON DELETE CASCADE,
  subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  email text,
  display_name text,
  role text NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'member', 'viewer')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'invited', 'suspended')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, subject)
);
CREATE UNIQUE INDEX IF NOT EXISTS organization_one_active_owner
  ON org.organization_memberships (organization_id)
  WHERE role = 'owner' AND status = 'active';
CREATE INDEX IF NOT EXISTS organization_memberships_subject_idx
  ON org.organization_memberships (subject, status);
CREATE INDEX IF NOT EXISTS organization_memberships_org_role_idx
  ON org.organization_memberships (organization_id, role, status);

CREATE TABLE IF NOT EXISTS org.organization_invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES org.organizations(id) ON DELETE CASCADE,
  email text NOT NULL CHECK (length(trim(email)) BETWEEN 3 AND 320),
  role text NOT NULL CHECK (role IN ('admin', 'operator', 'member', 'viewer')),
  token_hash char(64) NOT NULL UNIQUE CHECK (token_hash ~ '^[a-f0-9]{64}$'),
  invited_by_subject text NOT NULL,
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS organization_invitations_org_email_idx
  ON org.organization_invitations (organization_id, lower(email))
  WHERE accepted_at IS NULL AND revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS org.organization_audit_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES org.organizations(id) ON DELETE CASCADE,
  actor_subject text NOT NULL,
  action text NOT NULL CHECK (length(action) BETWEEN 1 AND 120),
  target_subject text,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS organization_audit_events_org_time_idx
  ON org.organization_audit_events (organization_id, created_at DESC);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA org TO infilink_web;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA org TO infilink_web;
ALTER DEFAULT PRIVILEGES FOR ROLE infilink_migrator IN SCHEMA org
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO infilink_web;
ALTER DEFAULT PRIVILEGES FOR ROLE infilink_migrator IN SCHEMA org
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO infilink_web;
COMMIT;
