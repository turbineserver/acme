#!/bin/bash
# Checks automatic certificates end to end against Pebble, Let's Encrypt's test authority.
#
#   checks/pebble/run.sh <pebble dir>
#
# <pebble dir> holds the `pebble` and `pebble-challtestsrv` programs of a Pebble release, anywhere
# beneath it; nothing is downloaded. Pebble, its DNS server and the program bind to 127.0.0.1 only:
# the directory on 14000, Pebble's management API on 15000, DNS on 8053 (every name is 127.0.0.1),
# and the challenges are validated on 15443 (tls-alpn-01) and 15080 (http-01). Pebble is run twice:
# with certificates of a day for `obtain`, then of 90 seconds for `renew`. Every process started is
# stopped by its PID on the way out, and the work directory is removed.
set -eu

if [ $# -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: $0 <directory holding pebble and pebble-challtestsrv>" >&2
  exit 2
fi
bin_dir=$(cd "$1" && pwd)
pebble=$(find "$bin_dir" -type f -name pebble | head -n 1)
challtestsrv=$(find "$bin_dir" -type f -name pebble-challtestsrv | head -n 1)
if [ -z "$pebble" ] || [ -z "$challtestsrv" ]; then
  echo "no pebble or pebble-challtestsrv under $bin_dir" >&2
  exit 2
fi
chmod u+x "$pebble" "$challtestsrv"

check_dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/acme-pebble.XXXXXX")
pids=()

stop_all() {
  for pid in ${pids[@]+"${pids[@]}"}; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in ${pids[@]+"${pids[@]}"}; do
    wait "$pid" 2>/dev/null || true
  done
  pids=()
}
trap 'stop_all; rm -rf "$work"' EXIT

# netstat, unlike lsof, sees what other accounts listen on.
listening=$(netstat -an -p tcp | grep LISTEN || true)
for port in 14000 15000 8053 8055 15443 15080; do
  if echo "$listening" | grep -qE "[.:]$port "; then
    echo "port $port is already in use" >&2
    exit 1
  fi
done

# The root and certificate Pebble's API is served under; the release has none of its own.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=acme pebble check API root" -keyout "$work/api-root.key" -out "$work/api-root.pem" 2> /dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=127.0.0.1" -keyout "$work/api.key" -out "$work/api.csr" 2> /dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$work/api.ext"
openssl x509 -req -in "$work/api.csr" -CA "$work/api-root.pem" -CAkey "$work/api-root.key" -CAcreateserial \
  -days 2 -extfile "$work/api.ext" -out "$work/api.pem" 2> /dev/null

# Runs Pebble, certificates living $2 seconds, and the program's phase $1 against it.
phase() {
  local name=$1 lifetime=$2
  printf '{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
    "certificate": "%s", "privateKey": "%s", "httpPort": 15080, "tlsPort": 15443, "ocspResponderURL": "",
    "externalAccountBindingRequired": false, "retryAfter": {"authz": 1, "order": 1},
    "profiles": {"default": {"description": "the check", "validityPeriod": %d}}}}\n' \
    "$work/api.pem" "$work/api.key" "$lifetime" > "$work/pebble-$name.json"

  "$challtestsrv" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
    -http01 "" -https01 "" -tlsalpn01 "" -doh "" > "$work/challtestsrv-$name.log" 2>&1 &
  pids+=($!)
  echo "challtestsrv started, pid $!"
  PEBBLE_VA_NOSLEEP=1 "$pebble" -config "$work/pebble-$name.json" -dnsserver 127.0.0.1:8053 \
    > "$work/pebble-$name.log" 2>&1 &
  pids+=($!)
  echo "pebble started, pid $!, certificates of $lifetime seconds"

  local tries=0
  until curl -sf --cacert "$work/api-root.pem" https://127.0.0.1:14000/dir > /dev/null; do
    tries=$((tries + 1))
    if [ $tries -ge 30 ]; then
      echo "pebble did not answer" >&2
      tail -n 20 "$work/pebble-$name.log" >&2
      return 1
    fi
    sleep 1
  done
  curl -sf --cacert "$work/api-root.pem" https://127.0.0.1:15000/roots/0 > "$work/issuing-root-$name.pem"

  local result=0
  avin run "$check_dir" -- "$name" https://127.0.0.1:14000/dir "$work/api-root.pem" \
    "$work/issuing-root-$name.pem" "$work/storage-$name" || result=$?
  echo "pebble's validations:"
  grep -E "authz|validat|Issued|order" "$work/pebble-$name.log" | grep -viE "^.*Pebble (running|version)" | tail -n 30 || true
  stop_all
  echo "pebble and challtestsrv stopped"
  return $result
}

phase obtain 86400
phase renew 90
echo "PASS: acme against pebble"
