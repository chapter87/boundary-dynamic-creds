CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';
GRANT CONNECT ON DATABASE appdb TO "{{name}}";
GRANT USAGE ON SCHEMA app TO "{{name}}";
GRANT SELECT ON ALL TABLES IN SCHEMA app TO "{{name}}";
