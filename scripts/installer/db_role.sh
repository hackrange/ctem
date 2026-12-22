# shellcheck shell=bash
# The app's own database role. Sourced by install.sh (needs common.sh). Author: Tim Rice <tim.j.rice@hackrange.com>
#
# PostgreSQL makes the account a database is created with (DB_USER) a superuser, and a superuser can read files and
# run programs on the database server. The app has no use for that, so it signs in as a second, ordinary role that
# owns its tables and nothing else. DB_USER stays for what the server's own scripts do: backup, restore, this step.
# Safe to run again: it creates what is missing, hands over what the app role doesn't own yet, and sets the
# role's password to the one in .env.

_APP_ROLE_SQL=$(cat <<'SQL'
\set pw `printf %s "$APP_PW"`
SET lock_timeout = '20s';
SELECT format('CREATE ROLE %I LOGIN', :'app') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app') \gexec
ALTER ROLE :"app" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'pw';
SELECT format('GRANT ALL ON DATABASE %I TO %I', current_database(), :'app') \gexec
-- a grant, not ownership: a schema with another owner shows up in backups as an entry the restore check refuses
GRANT ALL ON SCHEMA public TO :"app";
-- index health is measured with pgstattuple, installed here; the app reads it and the server's own counters (table
-- and log sizes for the Maintenance page) through the built-in monitoring role, which reads no files
CREATE EXTENSION IF NOT EXISTS pgstattuple;
GRANT pg_monitor TO :"app";
-- tables, views and free-standing sequences (a column's own sequence follows its table); never an extension's
SELECT format('ALTER %s %I.%I OWNER TO %I', CASE c.relkind WHEN 'S' THEN 'SEQUENCE' WHEN 'v' THEN 'VIEW'
              WHEN 'm' THEN 'MATERIALIZED VIEW' ELSE 'TABLE' END, n.nspname, c.relname, :'app')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S', 'v', 'm')
   AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = :'app')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e')
   AND NOT (c.relkind = 'S' AND EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype IN ('a', 'i')))
 ORDER BY c.relkind = 'S', c.relname \gexec
SELECT format('ALTER TYPE %I.%I OWNER TO %I', n.nspname, t.typname, :'app')
  FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
 WHERE n.nspname = 'public' AND t.typtype IN ('e', 'd') AND t.typowner <> (SELECT oid FROM pg_roles WHERE rolname = :'app')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = t.oid AND d.deptype = 'e') \gexec
SELECT format('ALTER ROUTINE %s OWNER TO %I', p.oid::regprocedure, :'app')
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE n.nspname = 'public' AND p.proowner <> (SELECT oid FROM pg_roles WHERE rolname = :'app')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e') \gexec
SQL
)

# What in the app's schema the app role still doesn't own (0 when the handover is complete)
_APP_ROLE_LEFT="SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm')
   AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = :'app')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype = 'e')"

app_role_in_use() {
  local app; app=$(env_get DB_APP_USER)
  [[ -n "$app" && "$(env_get DATABASE_URL)" == "postgresql+asyncpg://${app}:"* ]]
}

# ensure_app_role: needs the db container running. Returns 1 (and changes nothing in .env) when it can't finish, so
# the app keeps the sign-in it has. The caller stops the app first when it is running: changing a table's owner
# waits for whatever is reading it.
ensure_app_role() {
  local su db app pw left
  su=$(env_get DB_USER); su=${su:-openctem}; db=$(env_get DB_NAME); db=${db:-openctem}
  app=$(env_get DB_APP_USER); app=${app:-${su}_app}
  if ! [[ "$su" =~ ^[a-z_][a-z0-9_]{0,62}$ && "$db" =~ ^[a-z_][a-z0-9_]{0,62}$ && "$app" =~ ^[a-z_][a-z0-9_]{0,62}$ && "$app" != "$su" ]]; then
    warn "Unexpected DB_USER, DB_NAME or DB_APP_USER in .env."; return 1
  fi
  pw=$(env_get DB_APP_PASSWORD)
  if ! [[ "$pw" =~ ^[A-Za-z0-9_-]{16,128}$ ]]; then   # none yet; or the one the app already signs in with
    pw=$(env_get DATABASE_URL); pw=${pw#"postgresql+asyncpg://${app}:"}; pw=${pw%%@*}
    [[ "$pw" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || pw=$(genpass)
  fi
  wait_db "$su"
  printf '%s\n' "$_APP_ROLE_SQL" | APP_PW="$pw" _compose exec -T -e APP_PW db \
      psql -X -q -v ON_ERROR_STOP=1 -U "$su" -d "$db" -v app="$app" -f - >/dev/null \
    || { warn "Could not set up the app's database role."; return 1; }
  left=$(printf '%s\n' "$_APP_ROLE_LEFT" | _compose exec -T db psql -X -q -At -v ON_ERROR_STOP=1 -U "$su" -d "$db" -v app="$app" -f - | tr -d '\r') || left=""
  [[ "$left" == 0 ]] || { warn "The app's database role does not own every table yet (${left:-unknown} left)."; return 1; }
  # over TCP with its password, the way the app connects; the role must also not be a superuser
  [[ "$(PGPASSWORD="$pw" _compose exec -T -e PGPASSWORD db psql -X -q -At -h 127.0.0.1 -U "$app" -d "$db" \
        -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user" </dev/null 2>/dev/null | tr -d '\r')" == f ]] \
    || { warn "The app's database role could not sign in."; return 1; }
  env_set DB_APP_USER "$app" "$ENV_FILE"; env_set DB_APP_PASSWORD "$pw" "$ENV_FILE"
  env_set DATABASE_URL "postgresql+asyncpg://${app}:${pw}@db:5432/${db}" "$ENV_FILE"
  ok "The app signs in to the database as ${app}, an ordinary role (not a superuser)."
}

# For a server that is already running: a short stop of the app while its tables change hands, then a restart on
# the new sign-in. Leaves everything as it was when the step can't finish.
switch_app_role() {
  say "Giving the app its own database role (the app stops for a moment)..."
  _compose stop app worker worker-interactive beat </dev/null 2>/dev/null || true
  local rc=0
  _compose up -d db </dev/null >/dev/null 2>&1 || true
  ( ensure_app_role ) || rc=1   # in a subshell: a database that never answers ends the step, not this script
  (( rc == 0 )) || warn "The app keeps its current database sign-in. Fix the cause and run:  sudo bash ${INSTALL_DIR}/install.sh --db-role"
  _compose up -d --no-deps --force-recreate app worker worker-interactive beat </dev/null || die "Could not restart the app."
  wait_healthy 300 || die "The app did not come up. Check: docker compose -f ${COMPOSE_FILE} logs app"
  return "$rc"
}
