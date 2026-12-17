CREATE EXTENSION pg_safeside;
CREATE EXTENSION pg_stat_statements;
CREATE SCHEMA bench;
CREATE TABLE bench.mods (name text PRIMARY KEY, bytes bytea NOT NULL);
-- non-superuser caller, for the caller-role comparison
CREATE ROLE bench_user LOGIN IN ROLE safeside_user;
GRANT USAGE ON SCHEMA bench TO bench_user;
GRANT SELECT ON bench.mods TO bench_user;
-- native baseline: parse + plan + execute a statement n times through SPI, no wasm involved
CREATE FUNCTION bench.exec_loop(n int, q text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN FOR i IN 1..n LOOP EXECUTE q; END LOOP; END $$;
