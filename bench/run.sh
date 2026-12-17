#!/bin/bash
# Benchmark driver. Run as pgdev inside WSL:  bash bench/run.sh [step ...]
# steps: load cold coldhost warm breakdown sql fuel conc plancache perf coldperf strace   (perf, coldperf, strace: run as root)
# The bench cluster must be running (bench/cluster.sh start). Raw output goes to bench/results/.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
STATS="python3 $BENCH_DIR/stats.py"
PSQL="psql -X -q -At"
# timing runs: no pg_stat_statements overhead; the breakdown step switches it on explicitly
export PGOPTIONS='-c pg_stat_statements.track=none'

SQLS_Q1="SELECT 1"
SQLS_Q100="SELECT g AS a, 'row-' || g AS b FROM generate_series(1,100) g"
NS="1 10 100 1000"

log() { echo "[$(date +%T)] $*" >&2; }

# ---- load: compile guests and store them in bench.mods ---------------------------------------
step_load() {
  cd "$BENCH_DIR/guests"
  python3 gen_big.py 100 88 > "$WORK/big.wat"
  for g in trivial loop10m; do wat2wasm "$g.wat" -o "$WORK/$g.wasm"; done
  wat2wasm "$WORK/big.wat" -o "$WORK/big.wasm"
  for kind in q1 q100; do
    eval sql=\$SQLS_${kind^^}
    len=${#sql}
    for n in $NS; do
      tpl=sql_n.wat.in; [ $kind = q100 ] && tpl=sql_n_alloc.wat.in
      sed -e "s#@SQL@#$sql#" -e "s#@LEN@#$len#" -e "s#@N@#$n#" "$tpl" > "$WORK/sql_${kind}_$n.wat"
      wat2wasm "$WORK/sql_${kind}_$n.wat" -o "$WORK/sql_${kind}_$n.wasm"
    done
  done
  $PSQL -c "TRUNCATE bench.mods"
  for f in "$WORK"/*.wasm; do
    name=$(basename "$f" .wasm)
    { echo -n "INSERT INTO bench.mods VALUES ('$name', decode('"; xxd -p "$f" | tr -d '\n'; echo "', 'hex'));"; } > "$WORK/ins.sql"
    $PSQL -f "$WORK/ins.sql"
  done
  $PSQL -F ' ' -c "SELECT name, length(bytes) FROM bench.mods ORDER BY 1" | tee "$RESULTS/modules.txt"
}

# ---- helpers ---------------------------------------------------------------------------------
# pgb <label> <script> <clients> <seconds> <mod> [skip]  -> appends summary to results
pgb() {
  local label=$1 script=$2 c=$3 t=$4 mod=$5 skip=${6:-20}
  rm -f "$WORK"/pgb.*
  local out
  out=$(pgbench -n -M simple -c "$c" -j "$c" -T "$t" -l --log-prefix="$WORK/pgb" \
        -D mod="'$mod'" -D fuel=$FUEL -f "$BENCH_DIR/sql/$script" 2>&1)
  local tps; tps=$(echo "$out" | awk '/^tps/ {print $3}')
  local fails; fails=$(echo "$out" | awk '/failed transactions/ {print $5}')
  local line
  line=$(cat "$WORK"/pgb.* | awk '{print $3}' | $STATS --us --skip "$skip" --label "$label")
  echo -e "$line\ttps=$tps\tclients=$c\tfailed=${fails:-0}" | tee -a "$RESULTS/$CUR.txt"
}

# ---- 1. cold start ---------------------------------------------------------------------------
step_cold() {
  CUR=cold; : > "$RESULTS/$CUR.txt"
  local N=${COLD_N:-300}
  for mod in trivial big; do
    : > "$WORK/cold_$mod.raw"
    for i in $(seq $N); do
      $PSQL -v mod=$mod -f "$BENCH_DIR/sql/cold.sql" | awk '/^Time:/ {print $2}' | paste -sd' ' >> "$WORK/cold_$mod.raw"
    done
    for col in 1 2 3 4; do
      case $col in 1) lab="lookup_first_stmt";; 2) lab="wasm_run_COLD";; 3) lab="wasm_run_2nd_call";; 4) lab="wasm_run_3rd_call";; esac
      awk -v c=$col '{print $c}' "$WORK/cold_$mod.raw" | $STATS --label "$mod/$lab" | tee -a "$RESULTS/$CUR.txt"
    done
  done
  # session baseline without wasm: what a fresh backend's first statement costs by itself
  for mod in trivial big; do
    : > "$WORK/coldn_$mod.raw"
    for i in $(seq $N); do
      $PSQL -v mod=$mod -f "$BENCH_DIR/sql/cold_noop.sql" | awk '/^Time:/ {print $2}' | paste -sd' ' >> "$WORK/coldn_$mod.raw"
    done
    awk '{print $1}' "$WORK/coldn_$mod.raw" | $STATS --label "$mod/noop_first_stmt" | tee -a "$RESULTS/$CUR.txt"
    awk '{print $2}' "$WORK/coldn_$mod.raw" | $STATS --label "$mod/noop_2nd_stmt" | tee -a "$RESULTS/$CUR.txt"
  done
}

# ---- 2. warm ---------------------------------------------------------------------------------
step_warm() {
  CUR=warm; : > "$RESULTS/$CUR.txt"
  pgb "trivial/lookup_baseline" lookup.sql 1 10 trivial
  pgb "big/lookup_baseline" lookup.sql 1 10 big
  pgb "trivial/sha256_only" sha_only.sql 1 10 trivial
  pgb "big/sha256_only" sha_only.sql 1 10 big
  pgb "trivial/wasm_run" warm.sql 1 20 trivial
  pgb "big/wasm_run" warm.sql 1 30 big
  PGOPTIONS= PGUSER=bench_user pgb "trivial/wasm_run(non-superuser caller)" warm.sql 1 20 trivial
  PGOPTIONS= PGUSER=bench_user pgb "big/wasm_run(non-superuser caller)" warm.sql 1 30 big
  PGOPTIONS='-c pg_stat_statements.track=none -c synchronous_commit=on' pgb "trivial/wasm_run(synchronous_commit=on)" warm.sql 1 20 trivial
  pgb "trivial/hostsim_plain_sql(superuser)" hostsim.sql 1 10 trivial
  pgb "big/hostsim_plain_sql(superuser)" hostsim.sql 1 10 big
}

# ---- 3. breakdown: pg_stat_statements for host SPI -------------------------------------------
step_breakdown() {
  CUR=breakdown; : > "$RESULTS/$CUR.txt"
  for mod in trivial big; do
    $PSQL -c "SELECT pg_stat_statements_reset()" >/dev/null
    PGOPTIONS='-c pg_stat_statements.track=all' pgbench -n -M simple -c1 -T 15 -D mod="'$mod'" -D fuel=$FUEL -f "$BENCH_DIR/sql/warm.sql" > "$WORK/bd_$mod.pgb" 2>&1
    echo "== pg_stat_statements, module=$mod (warm, 1 client, track=all) ==" | tee -a "$RESULTS/$CUR.txt"
    awk '/number of transactions actually processed/ {print "transactions:", $NF}' "$WORK/bd_$mod.pgb" | tee -a "$RESULTS/$CUR.txt"
    $PSQL -F $'\t' -c "
      WITH t AS (SELECT max(calls) AS tx FROM pg_stat_statements WHERE query LIKE '%wasm_run(%')
      SELECT round(s.calls::numeric / t.tx, 2) AS calls_per_run,
             round(s.mean_exec_time::numeric * 1000, 1) AS mean_us,
             round((s.total_exec_time / t.tx * 1000)::numeric, 1) AS us_per_run,
             left(regexp_replace(s.query, '\s+', ' ', 'g'), 110) AS query
      FROM pg_stat_statements s, t
      WHERE s.query NOT LIKE '%pg_stat_statements%'
      ORDER BY s.total_exec_time DESC LIMIT 14" | tee -a "$RESULTS/$CUR.txt"
  done
}

# ---- 4. sys_sql round trips -----------------------------------------------------------------
step_sql() {
  CUR=sql; : > "$RESULTS/$CUR.txt"
  for kind in q1 q100; do
    for n in $NS; do
      pgb "sys_sql/$kind/N=$n" warm.sql 1 12 "sql_${kind}_$n" 10
    done
  done
  # native SPI baseline: same statements through plpgsql EXECUTE (parse+plan+execute each time)
  for kind in q1 q100; do
    eval sql=\$SQLS_${kind^^}
    for n in 1000; do
      echo "SELECT bench.exec_loop($n, \$q\$$sql\$q\$);" > "$WORK/exec_loop.sql"
      rm -f "$WORK"/pgb.*
      pgbench -n -M simple -c1 -T 8 -l --log-prefix="$WORK/pgb" -f "$WORK/exec_loop.sql" >/dev/null 2>&1
      cat "$WORK"/pgb.* | awk '{print $3}' | $STATS --us --skip 5 --label "native_plpgsql_EXECUTE/$kind/N=$n" | tee -a "$RESULTS/$CUR.txt"
    done
  done
}

# ---- 5. fuel / CPU loop ---------------------------------------------------------------------
step_fuel() {
  CUR=fuel; : > "$RESULTS/$CUR.txt"
  $PSQL -c "SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name='loop10m'), 'run', $FUEL)" | tee -a "$RESULTS/$CUR.txt"
  $PSQL -c "SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name='trivial'), 'run', $FUEL)" | tee -a "$RESULTS/$CUR.txt"
  pgb "loop10m/wasm_run" warm.sql 1 20 loop10m 3
  pgb "trivial/wasm_run" warm.sql 1 10 trivial 20
}

# ---- 6. concurrency -------------------------------------------------------------------------
step_conc() {
  CUR=conc; : > "$RESULTS/$CUR.txt"
  for c in 1 4 8; do pgb "trivial/c=$c" warm.sql $c 20 trivial; done
  for c in 1 4 8; do pgb "big/c=$c" warm.sql $c 30 big; done
}

# ---- perf (flat profile of one backend) -----------------------------------------------------
PERF=$(ls /usr/lib/linux-tools/*/perf 2>/dev/null | head -1)
step_perf() {
  CUR=perf; : > "$RESULTS/$CUR.txt"
  for mod in trivial big sql_q1_1000 sql_q100_100; do
    pgbench -n -M simple -c1 -T 14 -D mod="'$mod'" -D fuel=$FUEL -f "$BENCH_DIR/sql/warm.sql" >/dev/null 2>&1 &
    sleep 3
    pid=$($PSQL -c "SELECT pid FROM pg_stat_activity WHERE backend_type='client backend' AND query LIKE '%wasm_run%' AND pid <> pg_backend_pid() LIMIT 1")
    $PERF record -q -F 2999 -p "$pid" -o "$WORK/perf.$mod.data" -- sleep 8 >/dev/null 2>&1
    wait
    $PERF report -i "$WORK/perf.$mod.data" --stdio --no-children --sort dso,symbol -F overhead,sample,dso,symbol 2>/dev/null \
      | grep -v '^#' | grep -v '^$' > "$WORK/perf.$mod.txt"
    python3 "$BENCH_DIR/perf_cat.py" "$WORK/perf.$mod.txt" "$mod" | tee -a "$RESULTS/$CUR.txt"
  done
}

# ---- extra: cold start with host bookkeeping pre-warmed; plan cache invalidation cost --------
step_coldhost() {
  CUR=coldhost; : > "$RESULTS/$CUR.txt"
  local N=${COLD_N:-300}
  : > "$WORK/coldhost.raw"
  for i in $(seq $N); do
    $PSQL -v mod=trivial -f "$BENCH_DIR/sql/cold_host.sql" | awk '/^Time:/ {print $2}' | paste -sd' ' >> "$WORK/coldhost.raw"
  done
  local i=0
  for lab in lookup insert_blob insert_process insert_audit roles_query extowner_query wasm_run_FIRST_after_prewarm wasm_run_2nd; do
    i=$((i+1)); awk -v c=$i '{print $c}' "$WORK/coldhost.raw" | $STATS --label "trivial/$lab" | tee -a "$RESULTS/$CUR.txt"
  done
}

step_plancache() {
  CUR=plancache; : > "$RESULTS/$CUR.txt"
  : > "$WORK/plancache.raw"
  for i in $(seq 40); do
    $PSQL -f "$BENCH_DIR/sql/plancache.sql" | awk '/^Time:/ {print $2}' | paste -sd' ' >> "$WORK/plancache.raw"
  done
  i=0
  for lab in round_before_1 round_before_2 wasm_run_with_200_cached_plans round_after_1_replans_all round_after_2; do
    i=$((i+1)); awk -v c=$i '{print $c}' "$WORK/plancache.raw" | $STATS --label "200 plans/$lab" | tee -a "$RESULTS/$CUR.txt"
  done
}

# ---- differential profile of the first wasm_run in a fresh backend (run as root for kernel samples)
step_coldperf() {
  CUR=coldperf; : > "$RESULTS/$CUR.txt"
  local N=${COLD_N:-600}
  for v in none one; do
    $PERF record -q -a -F 10000 -o "$WORK/coldperf.$v.data" -- bash -c "for i in \$(seq $N); do psql -X -q -At -v mod=trivial -f '$BENCH_DIR/sql/cold_$v.sql' >/dev/null; done" >/dev/null 2>&1
    $PERF report -i "$WORK/coldperf.$v.data" --comm postgres --stdio --no-children --sort dso,symbol -F overhead,sample,dso,symbol 2>/dev/null \
      | grep -v '^#' | grep -v '^$' > "$WORK/coldperf.$v.txt"
  done
  PERF_HZ=10000 python3 "$BENCH_DIR/perf_cat.py" --diff "$WORK/coldperf.none.txt" "$WORK/coldperf.one.txt" $N | tee -a "$RESULTS/$CUR.txt"
}

# ---- syscalls per sys_sql call (needs strace, run as root): 1000 sys_sql calls per wasm_run -----
step_strace() {
  CUR=strace; : > "$RESULTS/$CUR.txt"
  pgbench -n -M simple -c1 -T 8 -D mod="'sql_q1_1000'" -D fuel=$FUEL -f "$BENCH_DIR/sql/warm.sql" >/dev/null 2>&1 &
  sleep 2
  pid=$($PSQL -c "SELECT pid FROM pg_stat_activity WHERE backend_type='client backend' AND query LIKE '%wasm_run%' AND pid <> pg_backend_pid() LIMIT 1")
  echo "strace -c of one backend for 3 s while it loops wasm_run(sql_q1_1000); divide calls by the number of sys_sql calls (about prlimit64/3):" | tee -a "$RESULTS/$CUR.txt"
  timeout 3 strace -c -p "$pid" 2>&1 | head -14 | tee -a "$RESULTS/$CUR.txt"
  wait
}

steps=("$@"); [ ${#steps[@]} -eq 0 ] && steps=(load cold warm breakdown sql fuel conc)
for s in "${steps[@]}"; do log "step $s"; "step_$s"; done
log done
