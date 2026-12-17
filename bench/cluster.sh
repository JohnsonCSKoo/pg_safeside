#!/bin/bash
# Run as pgdev. cluster.sh init | start | stop | status
set -euo pipefail
. "$(dirname "$0")/env.sh"
case "${1:-}" in
init)
  [ -d "$PGDATA" ] && { echo "$PGDATA exists"; exit 1; }
  mkdir -p "$PGHOST"
  initdb -D "$PGDATA" -U pgdev --auth-local=trust --auth-host=reject -E UTF8 --locale=C.UTF-8
  cat >> "$PGDATA/postgresql.conf" <<CONF
port = 55417
listen_addresses = ''
unix_socket_directories = '$PGHOST'
shared_buffers = 512MB
max_connections = 100
shared_preload_libraries = 'pg_safeside,pg_stat_statements'
pg_stat_statements.track = all
pg_stat_statements.max = 1000
synchronous_commit = off    # isolate CPU cost from WAL flush latency (see docs/bench.md)
fsync = on
autovacuum = off            # keep os.* growth from adding background noise during runs
log_min_messages = warning
logging_collector = off
CONF
  pg_ctl -D "$PGDATA" -l /home/pgdev/bench-pg.log -w start
  createdb bench
  psql -X -q -f "$BENCH_DIR/sql/init.sql"
  pg_ctl -D "$PGDATA" -w stop
  ;;
start)  mkdir -p "$PGHOST"; pg_ctl -D "$PGDATA" -l /home/pgdev/bench-pg.log -w start ;;
stop)   pg_ctl -D "$PGDATA" -m fast -w stop ;;
status) pg_ctl -D "$PGDATA" status ;;
*) echo "usage: $0 init|start|stop|status"; exit 2 ;;
esac
