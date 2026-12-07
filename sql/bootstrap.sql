-- The protected database: nobody connects unless a role is granted CONNECT explicitly,
-- so a dynamic credential's grant (and its revocation) is the whole of its access.
REVOKE CONNECT ON DATABASE appdb FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS app;
CREATE TABLE IF NOT EXISTS app.orders (id int PRIMARY KEY, item text NOT NULL);
INSERT INTO app.orders VALUES (1, 'widget'), (2, 'gadget'), (3, 'gizmo') ON CONFLICT DO NOTHING;
