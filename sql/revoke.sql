SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA app FROM "{{name}}";
REVOKE USAGE ON SCHEMA app FROM "{{name}}";
REVOKE CONNECT ON DATABASE appdb FROM "{{name}}";
DROP ROLE IF EXISTS "{{name}}";
