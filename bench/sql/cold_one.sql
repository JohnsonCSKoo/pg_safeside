SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = :'mod'), 'run', 10000000000) \g /dev/null
