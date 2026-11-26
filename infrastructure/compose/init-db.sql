-- Initialize non-superuser application role for Row-Level Security enforcement
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'sentinel_app') THEN
        CREATE ROLE sentinel_app LOGIN PASSWORD 'local_dev_app_only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE identitysentinel TO sentinel_app;
GRANT USAGE ON SCHEMA public TO sentinel_app;
