#!/bin/sh
# Sample app for the Curlix demo: run the same query direct to the
# seeded database and through the Curlix listener, print both, and
# fail closed (non-zero exit) if a raw email or SSN comes back
# through Curlix or if no masking marker is present.
#
# Direct access exists only inside the demo network, to show the
# difference. In a real deployment clients get no direct route to
# the database. Credentials come from the environment and are never
# printed.
set -eu

direct_host="${DIRECT_HOST:-postgres}"
direct_port="${DIRECT_PORT:-5432}"
curlix_host="${CURLIX_HOST:-gateway}"
curlix_port="${CURLIX_PORT:-25433}"
db_user="${DEMO_DB_USER:-demo}"
db_name="${DEMO_DB_NAME:-appdb}"
export PGPASSWORD="${DEMO_DB_PASSWORD:-demo}"

echo "sample-app: starting (direct vs through Curlix)"

query="SELECT full_name AS person, email AS contact, ssn AS tax_id, city FROM customers ORDER BY id LIMIT 3;"

run_query() {
  psql -h "$1" -p "$2" -U "$db_user" -d "$db_name" \
    -v ON_ERROR_STOP=1 -P pager=off -c "$query" 2>/dev/null
}

# Wait for the direct path (seeded database) first.
attempt=0
until direct_out="$(run_query "$direct_host" "$direct_port")"; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "sample-app: direct database not reachable after 60s" >&2
    exit 1
  fi
  sleep 2
done

# Then wait for the governed path: agent registration and the
# masking services can take a minute on first start. A response is
# only accepted once it is masked; raw values are never accepted,
# and a timeout fails the demo instead of passing quietly.
attempt=0
curlix_out=""
while :; do
  if out="$(run_query "$curlix_host" "$curlix_port")"; then
    case "$out" in
      *'@example.com'*|*'123-45-6789'*|*'234-56-7890'*|*'345-67-8901'*)
        echo "sample-app: waiting for masking on the Curlix path..." ;;
      *'[EMAIL]'*|*'[SSN]'*|*'[MASKED]'*|*'[email]'*|*'[ssn]'*|*REDACTED*|*'<EMAIL_ADDRESS>'*|*'<US_SSN>'*)
        curlix_out="$out"
        break
        ;;
      *)
        echo "sample-app: Curlix path answered without a masking marker, retrying..." ;;
    esac
  fi
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 60 ]; then
    echo "sample-app: FAIL - no masked result through Curlix after 120s" >&2
    exit 1
  fi
  sleep 2
done

echo "== Direct to the database (demo network only) =="
printf '%s\n' "$direct_out"
echo
echo "== Same query through Curlix (masked) =="
printf '%s\n' "$curlix_out"
echo

# Final assertions on the accepted governed result.
case "$curlix_out" in
  *'@example.com'*|*'123-45-6789'*|*'234-56-7890'*|*'345-67-8901'*)
    echo "sample-app: FAIL - raw sensitive value returned through Curlix" >&2
    exit 1
    ;;
esac
case "$curlix_out" in
  *Austin*) : ;;
  *)
    echo "sample-app: FAIL - unclassified column (city) missing through Curlix" >&2
    exit 1
    ;;
esac

echo "sample-app: PASS - email and SSN masked through Curlix, name and city visible"
