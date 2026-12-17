SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = :mod), 'run', :fuel);
