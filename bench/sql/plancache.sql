-- Cost of Sandbox::enter's ResetPlanCache(): 200 prepared statements cached in this backend,
-- time one round of executing all of them before and after a wasm_run (which invalidates them all).
\timing off
DO $$ BEGIN FOR i IN 1..200 LOOP
  EXECUTE format('PREPARE p%s AS SELECT count(*) FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid WHERE c.relname = $1 AND a.attnum > %s', i, i % 5);
END LOOP; END $$;
CREATE OR REPLACE FUNCTION pg_temp.round() RETURNS void LANGUAGE plpgsql AS $$
BEGIN FOR i IN 1..200 LOOP EXECUTE format('EXECUTE p%s(''pg_class'')', i); END LOOP; END $$;
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = 'trivial'), 'run', 10000000000) \g /dev/null
\timing on
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = 'trivial'), 'run', 10000000000) \g /dev/null
SELECT pg_temp.round() \g /dev/null
SELECT pg_temp.round() \g /dev/null
