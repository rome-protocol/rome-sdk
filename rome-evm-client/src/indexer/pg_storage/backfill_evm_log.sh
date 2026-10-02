#!/usr/bin/env bash
# Chunked, resumable, throttled backfill of evm_log.
#
#   ./backfill_evm_log.sh run    <DATABASE_URL> [CHUNK] [SLEEP_SEC] [FROM] [TO]
#   ./backfill_evm_log.sh verify <DATABASE_URL> [CHUNK] [FROM] [TO]
#
# If several databases share one Postgres instance, an unthrottled backfill can
# starve reads on the others too — do not set SLEEP_SEC to 0 on a live instance.
#
# `verify` is the gate for the read-path migration: it exits non-zero with the missing
# count, because an incomplete evm_log plus that migration returns fewer logs with no error.
set -euo pipefail

MODE="${1:?usage: run|verify <DATABASE_URL> ...}"
URL="${2:?DATABASE_URL required}"
CHUNK="${3:-50000}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SQL_FILE="$HERE/backfill_evm_log.sql"

psql_q() { psql "$URL" -v ON_ERROR_STOP=1 -qAt -c "$1"; }

# Strip comments and the trailing semicolon so the statement can be wrapped in
# PREPARE (psql cannot bind $1/$2 directly, but diesel — and therefore the test
# that guards this file — requires them). One file, two callers, no drift.
stmt() { grep -v '^[[:space:]]*--' "$SQL_FILE" | sed 's/;[[:space:]]*$//'; }

# Total logs recorded in the JSONB source for a slot range.
expected_sql() {
  echo "SELECT coalesce(sum(jsonb_array_length(
            CASE WHEN jsonb_typeof(tx_result->'logs') = 'array'
                 THEN tx_result->'logs' ELSE '[]'::jsonb END)), 0)
        FROM evm_tx_result WHERE slot_number >= $1 AND slot_number < $2;"
}

bounds() {
  psql_q "SELECT coalesce(min(slot_number),0) || ' ' || coalesce(max(slot_number),-1) FROM evm_tx_result;"
}

case "$MODE" in
  run)
    SLEEP="${4:-1}"
    read -r MIN MAX <<<"$(bounds)"
    FROM="${5:-$MIN}"; TO="${6:-$((MAX + 1))}"
    echo "backfill: slots [$FROM, $TO)  chunk=$CHUNK  sleep=${SLEEP}s"
    [ "$SLEEP" = "0" ] && echo "WARNING: sleep=0 — this instance is shared across chains" >&2
    STMT="$(stmt)"
    lo="$FROM"; total=0; t0=$(date +%s)
    while [ "$lo" -lt "$TO" ]; do
      hi=$(( lo + CHUNK )); [ "$hi" -gt "$TO" ] && hi="$TO"
      # -At, NOT -qAt: -q suppresses the "INSERT 0 N" command tag this parses, so the
      # grep finds nothing, exits 1, and set -e kills the loop AFTER the first chunk —
      # exit 0, one second, 977 of 5.3M rows done. `|| true` keeps a missing tag from
      # ever aborting the run again.
      n=$(psql "$URL" -v ON_ERROR_STOP=1 -At \
            -c "PREPARE bf(bigint,bigint) AS $STMT; EXECUTE bf($lo,$hi);" 2>&1 \
          | grep -oE 'INSERT 0 [0-9]+' | awk '{print $3}' | tail -1 || true)
      n="${n:-0}"; total=$(( total + n ))
      pct=$(( 100 * (hi - FROM) / (TO - FROM) ))
      echo "  [$pct%] slots $lo..$hi  +$n rows  (total $total, $(( $(date +%s) - t0 ))s)  resume-from=$hi"
      lo="$hi"
      sleep "$SLEEP"
    done
    echo "backfill inserted $total rows in $(( $(date +%s) - t0 ))s"
    echo "NOW RUN: $0 verify \"\$DATABASE_URL\" $CHUNK $FROM $TO   (must report 0 missing)"
    ;;

  verify)
    read -r MIN MAX <<<"$(bounds)"
    FROM="${4:-$MIN}"; TO="${5:-$((MAX + 1))}"
    echo "verify: slots [$FROM, $TO)  chunk=$CHUNK"
    lo="$FROM"; miss=0; exp_all=0; got_all=0
    while [ "$lo" -lt "$TO" ]; do
      hi=$(( lo + CHUNK )); [ "$hi" -gt "$TO" ] && hi="$TO"
      exp=$(psql_q "$(expected_sql "$lo" "$hi")")
      got=$(psql_q "SELECT count(*) FROM evm_log WHERE slot_number >= $lo AND slot_number < $hi;")
      exp_all=$(( exp_all + exp )); got_all=$(( got_all + got ))
      if [ "$exp" -ne "$got" ]; then
        miss=$(( miss + exp - got ))
        echo "  MISMATCH slots $lo..$hi: jsonb=$exp evm_log=$got  (backfill this range)"
      fi
      lo="$hi"
    done
    echo "verify: jsonb=$exp_all evm_log=$got_all missing=$miss"
    if [ "$miss" -ne 0 ]; then
      echo "FAIL: $miss log rows missing — do NOT apply the read-path migration here" >&2
      exit 1
    fi
    echo "PASS: evm_log is complete for [$FROM, $TO) — read-path migration may be applied"
    ;;

  *) echo "usage: $0 run|verify <DATABASE_URL> ..." >&2; exit 2 ;;
esac
