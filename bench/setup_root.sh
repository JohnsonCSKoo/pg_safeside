#!/bin/bash
# Run as root in WSL. Installs a separate PGDG Postgres 17 (does not touch ~/.pgrx).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get install -y postgresql-common ca-certificates curl
/usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y
# do not let the package create/start a default 17/main cluster on :5432
echo "create_main_cluster = false" >> /etc/postgresql-common/createcluster.conf
apt-get install -y postgresql-17 postgresql-server-dev-17
pg_lsclusters   # must list nothing
# perf for profiling (the stock WSL2 kernel has no matching linux-tools; the generic 6.8 perf works
# with software events)
apt-get install -y linux-tools-generic linux-tools-common
ls /usr/lib/linux-tools/*/perf
