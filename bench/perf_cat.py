#!/usr/bin/env python3
"""Aggregate a flat `perf report --sort dso,symbol -F overhead,sample,dso,symbol` listing into categories.
usage: perf_cat.py <perf.txt> <label>                 per-category share + top symbols
       perf_cat.py --diff <a.txt> <b.txt> <nsessions> per-category (b - a) in microseconds per session
                                                      (needs the sampling frequency in PERF_HZ, default 10000)"""
import sys, re, os, collections

def parse(path):
    rows = []
    for l in open(path):
        m = re.match(r'\s*([\d.]+)%\s+(\d+)\s+(\S+)\s+(?:\[.\]\s+|\[k\]\s+)?(.*)$', l)
        if m: rows.append((float(m[1]), int(m[2]), m[3], m[4].strip()))
    return rows

PG = [
 ('postgres: parse (lex/gram/analyze)', r'yyparse|yylex|raw_parser|^transform|^parse_|parser_|makeColumnRef|ParseFuncOrColumn|scanner_|lookup_|FigureColname|coerce|^make[A-Z]|check_stack|pg_parse_query|pg_analyze|parse_analyze'),
 ('postgres: planner', r'planner|^create_|^set_[a-z_]*(rel|pathlist)|get_relation_info|^cost_|preprocess|^add_path|build_|^make_|expression_tree|estimate_|clauselist|restriction|^get_|find_|query_planner|join_search|pull_up|^eval_const|^fix_|^set_plan|^set_|extract_|distribute|match_|generate_|indexcol|^equivalenceclass|^process_|^remove_'),
 ('postgres: plancache / invalidation', r'ResetPlanCache|PlanCache|plancache|Invalidat|invalidat|RevalidateCachedQuery|CachedPlan|BuildCachedPlan|copyObject|^_copy|^_equal|^_out|^_read|nodeToString|stringToNode|pg_strtok'),
 ('postgres: executor/SPI/heap/index', r'^Exec|^heap_|^index_|^bt|^_bt|^SPI|^Spi|^tuple|^slot|^ss_|^tts_|Portal|^table_|^systable|^hash(?!_search)|^int[248]|^numeric|^text|^name|datum|^FunctionCall|^fmgr|^pg_detoast|^detoast|^toast|^ReadBuffer|Buffer|^LWLock|^Pin|^Unpin|^relation_|^ReleaseSysCache|^SearchSysCache|^BuildHeap'),
 ('postgres: commit/WAL/xact', r'Xact|XLog|^CommitTransaction|^RecordTransaction|^AbortTransaction|^smgr|^Finish|^Prepare|^Start'),
 ('postgres: memory contexts / caches', r'AllocSet|palloc|MemoryContext|^pfree|^repalloc|hash_search|hash_seq|^lappend|^list_|^lcons|^lfirst|catcache|CatCache|relcache|RelationBuild|^Relation|syscache|^SysCache'),
]
RUST = [
 ('wasmtime: compile (cranelift, validate, emit)', r'cranelift|regalloc|wasmtime_environ|object::|gimli|wasmparser|FuncTranslator|wasmtime_internal_cranelift|wasmtime::compile|wasmtime::engine|Compiler|wasmtime_internal_unwinder'),
 ('sha256 (host)', r'sha2|Sha256|compress256'),
 ('wasmtime: runtime/instantiate/store/call', r'wasmtime|instantiat|Linker|Store|vm::'),
 ('pg_safeside: sys_sql/JSON/bounds/glue', r'pg_safeside|JsonOut|pgrx|cee_scape|serde'),
 ('rust alloc/memcpy', r'alloc|memcpy|memset|memmove|dealloc'),
]
def cat(dso, sym):
    s = sym
    if 'pg_safeside' in dso:
        for n, r in RUST:
            if re.search(r, s): return n
        return 'pg_safeside.so: other'
    if 'libc' in dso or 'ld-linux' in dso:
        return 'libc (malloc/free/memcpy/read/...)'
    if 'kernel' in dso: return 'kernel (syscalls, page faults, mmap, scheduler)'
    if 'postgres' in dso:
        for n, r in PG:
            if re.search(r, s): return n
        return 'postgres: other'
    return 'other: ' + dso

def agg(rows):
    a = collections.Counter(); tot = 0
    for pct, n, dso, sym in rows:
        a[cat(dso, sym)] += n; tot += n
    return a, tot

if __name__ == '__main__':
    if sys.argv[1] == '--diff':
        a, ta = agg(parse(sys.argv[2])); b, tb = agg(parse(sys.argv[3])); n = int(sys.argv[4])
        hz = float(os.environ.get('PERF_HZ', 10000)); us = 1e6 / hz / n
        print(f'per-session CPU difference (b - a), microseconds, total a={ta*us:.0f} b={tb*us:.0f}')
        for k in sorted(set(a) | set(b), key=lambda k: -(b[k] - a[k])):
            d = (b[k] - a[k]) * us
            if abs(d) >= 5: print(f'{d:9.0f} us  {k}   (a={a[k]*us:.0f} b={b[k]*us:.0f})')
        sys.exit()
    rows = parse(sys.argv[1]); a, tot = agg(rows)
    print(f'--- perf {sys.argv[2]}  (samples={tot}) ---')
    for k, v in a.most_common():
        if v / tot >= 0.002: print(f'{100*v/tot:6.1f}%  {k}')
    print('top symbols:')
    for pct, n, dso, sym in sorted(rows, key=lambda r: -r[0])[:25]:
        print(f'{pct:6.2f}%  [{dso}] {sym[:110]}')
