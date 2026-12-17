-- cold-session baseline without wasm: first statement of a fresh backend
\timing on
SELECT length(bytes) FROM bench.mods WHERE name = :'mod' \g /dev/null
SELECT length(bytes) FROM bench.mods WHERE name = :'mod' \g /dev/null
