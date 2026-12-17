//! Stand-alone wasmtime timings with the same Config as pg_safeside's engine.rs (no Postgres).
//! usage: engine-bench <trivial.wasm> <big.wasm> <loop10m.wasm>
use std::time::Instant;
use wasmtime::*;

fn ext_config() -> Config {
    // mirrors pg_safeside/src/engine.rs build_engine()
    let mut c = Config::new();
    c.consume_fuel(true);
    c.epoch_interruption(true);
    c.max_wasm_stack(512 * 1024);
    c.signals_based_traps(false);
    c.memory_reservation(0);
    c.memory_guard_size(0);
    c.memory_reservation_for_growth(0);
    c.guard_before_linear_memory(false);
    c
}

fn stats(label: &str, mut v: Vec<f64>) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| v[((v.len() - 1) as f64 * q).round() as usize];
    println!("{label:<58} n={:<5} median={:>9.1} us  p95={:>9.1} us  min={:>9.1} us", v.len(), p(0.5), p(0.95), v[0]);
}

fn time<T>(n: usize, mut f: impl FnMut() -> T) -> Vec<f64> {
    (0..n).map(|_| { let t = Instant::now(); let r = f(); std::hint::black_box(r); t.elapsed().as_secs_f64() * 1e6 }).collect()
}

fn run_once(engine: &Engine, m: &Module, fuel: bool, epoch: bool) -> Result<(i64, u64)> {
    let mut store = Store::new(engine, ());
    if fuel { store.set_fuel(10_000_000_000)?; }
    if epoch { store.set_epoch_deadline(u64::MAX / 2); }
    let linker: Linker<()> = Linker::new(engine);
    let inst = linker.instantiate(&mut store, m)?;
    let f = inst.get_typed_func::<(), i64>(&mut store, "run")?;
    let r = f.call(&mut store, ())?;
    let used = if fuel { 10_000_000_000 - store.get_fuel()? } else { 0 };
    Ok((r, used))
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let trivial = std::fs::read(&a[1])?;
    let big = std::fs::read(&a[2])?;
    let lp = std::fs::read(&a[3])?;
    println!("module sizes: trivial={} big={} loop10m={}", trivial.len(), big.len(), lp.len());

    {
        // first-ever use in a fresh process: lazy init (ISA, statics, page faults of the binary)
        let t = Instant::now(); let e = Engine::new(&ext_config())?; let t_engine = t.elapsed();
        let t = Instant::now(); let m = Module::new(&e, &trivial)?; let t_mod = t.elapsed();
        let t = Instant::now(); let mut s = Store::new(&e, ()); s.set_fuel(1000)?; s.set_epoch_deadline(1); let l: Linker<()> = Linker::new(&e); let _i = l.instantiate(&mut s, &m)?; let t_inst = t.elapsed();
        let t = Instant::now(); let _m2 = Module::new(&e, &trivial)?; let t_mod2 = t.elapsed();
        println!("FIRST USE in fresh process: Engine::new={:.1} us  Module::new(trivial)={:.1} us  Store+instantiate={:.1} us  (2nd Module::new(trivial)={:.1} us)", t_engine.as_secs_f64()*1e6, t_mod.as_secs_f64()*1e6, t_inst.as_secs_f64()*1e6, t_mod2.as_secs_f64()*1e6);
    }
    stats("Engine::new (ext config)", time(50, || Engine::new(&ext_config()).unwrap()));
    let engine = Engine::new(&ext_config())?;
    let dflt = Engine::new(&Config::new())?;

    stats("wasmparser validate_all trivial", time(200, || wasmparser::Validator::new().validate_all(&trivial).unwrap()));
    stats("wasmparser validate_all big", time(200, || wasmparser::Validator::new().validate_all(&big).unwrap()));

    precheck_stats(&trivial, &big);
    stats("Module::new trivial (ext config)", time(200, || Module::new(&engine, &trivial).unwrap()));
    stats("Module::new big    (ext config)", time(40, || Module::new(&engine, &big).unwrap()));
    stats("Module::new big    (default config: no fuel/epoch)", time(40, || Module::new(&dflt, &big).unwrap()));
    {
        let mut c = ext_config();
        c.cranelift_opt_level(OptLevel::None);
        let e = Engine::new(&c)?;
        stats("Module::new big    (ext config, opt_level=none)", time(40, || Module::new(&e, &big).unwrap()));
        c = ext_config();
        c.cranelift_opt_level(OptLevel::SpeedAndSize);
        let e = Engine::new(&c)?;
        stats("Module::new big    (ext config, opt_level=speed_and_size)", time(40, || Module::new(&e, &big).unwrap()));
    }

    let mt = Module::new(&engine, &trivial)?;
    let mb = Module::new(&engine, &big)?;
    let ml = Module::new(&engine, &lp)?;
    let linker: Linker<()> = Linker::new(&engine);
    stats("Store::new + set_fuel/epoch (no instantiate)", time(500, || { let mut s = Store::new(&engine, ()); s.set_fuel(1000).unwrap(); s.set_epoch_deadline(1); s }));
    stats("instantiate trivial (fresh Store, ext config)", time(500, || { let mut s = Store::new(&engine, ()); s.set_fuel(1000).unwrap(); s.set_epoch_deadline(1); linker.instantiate(&mut s, &mt).unwrap() }));
    stats("instantiate big     (fresh Store, ext config)", time(500, || { let mut s = Store::new(&engine, ()); s.set_fuel(1000).unwrap(); s.set_epoch_deadline(1); linker.instantiate(&mut s, &mb).unwrap() }));
    let mtd = Module::new(&dflt, &trivial)?;
    let ld: Linker<()> = Linker::new(&dflt);
    stats("instantiate trivial (fresh Store, DEFAULT config: guard pages)", time(500, || { let mut s = Store::new(&dflt, ()); ld.instantiate(&mut s, &mtd).unwrap() }));
    stats("instantiate+call trivial (ext config)", time(500, || run_once(&engine, &mt, true, true).unwrap()));

    // serialize / deserialize: what a compiled-module cache would pay instead of Module::new
    let sb = mb.serialize()?;
    println!("serialized big module: {} bytes", sb.len());
    stats("Module::deserialize big (cache hit cost)", time(200, || unsafe { Module::deserialize(&engine, &sb).unwrap() }));
    let st = mt.serialize()?;
    stats("Module::deserialize trivial", time(500, || unsafe { Module::deserialize(&engine, &st).unwrap() }));

    // CPU loop, 10M iterations: fuel / epoch overhead
    for (name, fuel, epoch) in [("fuel+epoch (ext)", true, true), ("epoch only", false, true), ("fuel only", true, false), ("neither", false, false)] {
        let mut c = ext_config();
        c.consume_fuel(fuel);
        c.epoch_interruption(epoch);
        let e = Engine::new(&c)?;
        let m = Module::new(&e, &lp)?;
        let (r, used) = run_once(&e, &m, fuel, epoch)?;
        let t = time(30, || run_once(&e, &m, fuel, epoch).unwrap());
        stats(&format!("loop10m exec, {name} (result={r} fuel_used={used})"), t);
    }
    // same, default memory config (guard pages, signals-based traps) to isolate A9 for this loop
    {
        let m = Module::new(&dflt, &lp)?;
        let t = time(30, || run_once(&dflt, &m, false, false).unwrap());
        stats("loop10m exec, default Config (no fuel, no epoch, guard pages)", t);
    }
    Ok(())
}

/// Copy of `pg_safeside/src/engine.rs::precheck` (the A12 caps pre-pass, no validation, no
/// codegen). Run on every `wasm_run` call, also on module-cache hits.
fn precheck(bytes: &[u8], max_functions: u64, max_body: u64, max_locals: u64) -> std::result::Result<(), String> {
    use wasmparser::{Parser, Payload};
    let mut bodies: u64 = 0;
    let mut declared: u64 = 0;
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.map_err(|e| e.to_string())? {
            Payload::TypeSection(r) if r.count() > 10_000 => return Err("types".into()),
            Payload::ImportSection(r) if r.count() > 10_000 => return Err("imports".into()),
            Payload::ExportSection(r) if r.count() > 10_000 => return Err("exports".into()),
            Payload::GlobalSection(r) if r.count() > 10_000 => return Err("globals".into()),
            Payload::ElementSection(r) if r.count() > 10_000 => return Err("elements".into()),
            Payload::DataSection(r) if r.count() > 10_000 => return Err("data".into()),
            Payload::FunctionSection(r) => {
                declared += r.count() as u64;
                if declared > max_functions { return Err("functions".into()); }
            }
            Payload::CodeSectionStart { count, .. } if count as u64 > max_functions => return Err("bodies".into()),
            Payload::CodeSectionEntry(body) => {
                bodies += 1;
                if bodies > max_functions { return Err("bodies".into()); }
                let r = body.range();
                if (r.end - r.start) as u64 > max_body { return Err("body bytes".into()); }
                let mut total: u64 = 0;
                for l in body.get_locals_reader().map_err(|e| e.to_string())? {
                    let (n, _) = l.map_err(|e| e.to_string())?;
                    total += n as u64;
                    if total > max_locals { return Err("locals".into()); }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub fn precheck_stats(trivial: &[u8], big: &[u8]) {
    stats("precheck (A12 caps pre-pass) trivial", time(500, || precheck(trivial, 10_000, 131_072, 10_000).unwrap()));
    stats("precheck (A12 caps pre-pass) big", time(500, || precheck(big, 10_000, 131_072, 10_000).unwrap()));
}
