#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

# Prepare an empty Postgres 16 for oaf-triggers' database tests, the way an install does it:
#   1. oaf-api's bootstrap (roles, password files), from the pinned oaf-api image;
#   2. oaf-api's own migrations, in its MIGRATION_ORDER, from the same image;
#   3. this repository's m11_triggers migrations, run by the same image's oaf-migrate so that
#      the image's post-upgrade guard checks them (an image whose guard does not describe
#      m11_triggers' chain fails here, which is the point: see ci/oaf-api-image).
#
# Usage: scripts/db_setup.sh <image> <host> <port> <secrets-dir>
#   <image>        the oaf-api image, by digest or image id (see ci/oaf-api-image)
#   <host> <port>  a Postgres 16 whose superuser is postgres/postgres, reachable from the host
#   <secrets-dir>  an empty directory; bootstrap writes each login's password file there
# The password files stay on the host, in <secrets-dir>, and are never copied into an image.
set -euo pipefail

image=$1
host=$2
port=$3
secrets=$4
here=$(cd "$(dirname "$0")/.." && pwd)

mkdir -p "$secrets"
chmod 0700 "$secrets"
run() {
  docker run --rm --network host --user "$(id -u):$(id -g)" "$@"
}

bootstrap_out=$(run -v "$secrets:/secrets" \
  -e OAF_BOOTSTRAP_ADMIN_URL="postgresql://postgres:postgres@$host:$port/postgres" \
  "$image" oaf-migrate bootstrap --secrets-dir /secrets)
# Bootstrap prints oaf_maint's password once and stores it nowhere, which is right for an install
# and leaves a test of this module's purge (granted to oaf_maint) with no way to be that login.
# Kept here in the same throwaway directory
# as the other password files, which this script's caller deletes when the job ends.
printf '%s\n' "$bootstrap_out" \
  | awk '/^oaf_maint password/ { getline; gsub(/^[ \t]+|[ \t]+$/, "", $0); print; exit }' \
  > "$secrets/oaf_maint.password"
test -s "$secrets/oaf_maint.password" || {
  echo "db_setup: bootstrap printed no oaf_maint password" >&2; exit 1; }
chmod 0600 "$secrets/oaf_maint.password"

owner_url="postgresql://oaf_owner:$(cat "$secrets/oaf_owner.password")@$host:$port/oaf"
# A module whose package the image does not ship yet has delivered nothing (oaf-api's
# MIGRATION_PACKAGES docstring); it is skipped, as oaf-api's own guard job skips it.
modules=$(run --entrypoint python "$image" -c '
import importlib.util as u
from oaf_api.db.migrations import MIGRATION_ORDER as o, MIGRATION_PACKAGES as p
def shipped(name):
    try:
        return u.find_spec(name) is not None
    except ModuleNotFoundError:
        return False
print("\n".join(f"{m} {p[m]}" for m in o if shipped(p[m])))')
while read -r module package; do
  run "$image" oaf-migrate upgrade --module "$module" --migrations "$package" \
    --database-url "$owner_url"
done <<<"$modules"

run -v "$here/src:/triggers:ro" -e PYTHONPATH=/triggers "$image" \
  oaf-migrate upgrade --module m11_triggers --migrations oaf_triggers.migrations \
  --database-url "$owner_url"
echo "db_setup: oaf-api modules and m11_triggers migrated; guard clean"
