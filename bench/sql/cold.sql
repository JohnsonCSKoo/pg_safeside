-- one fresh psql session per sample: [1] lookup, [2] first (cold) wasm_run, [3][4] warm wasm_run
\timing on
SELECT length(bytes) FROM bench.mods WHERE name = :'mod' \g /dev/null
SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = :'mod'), 'run', 10000000000) \g /dev/null
SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = :'mod'), 'run', 10000000000) \g /dev/null
SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = :'mod'), 'run', 10000000000) \g /dev/null
