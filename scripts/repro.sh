#!/bin/bash
## Live evil-relay reproduction for the Tor-log-trust investigation.
##
## 1. Build a patched Tor (env-gated post-dated link cert; see
##    evil-relay-postdate.patch). Run this script from the patched Tor source
##    root, OR set PATCHED_TOR to an already-built patched tor binary.
## 2. Run the patched tor as an evil bridge with TOR_EVIL_POSTDATE_DAYS set.
## 3. Point a STOCK tor client at it via a Bridge line, logging BOTH at notice
##    (the shipped /run/tor/log level) AND at info, in one run.
## 4. Show: the cert-lifetime line appears at [info] only; the notice sink (the
##    shipped config) DROPS it; a faithful copy of the helper's grep/sed extracts
##    the attacker future date from the info log and NOTHING from the notice log.
##
## Tor dislikes running as root; run this as an unprivileged user.
## Requires: a stock tor binary (STOCK_TOR, default /usr/sbin/tor) and the build
## toolchain for Tor if PATCHED_TOR is not already built.
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

root="${PWD}"
nproc_count="$(nproc)"
patched_tor="${PATCHED_TOR:-${root}/src/app/tor}"
stock_tor="${STOCK_TOR:-/usr/sbin/tor}"
postdate_days="${POSTDATE_DAYS:-365}"

log() {
  printf '%s\n' "[repro $(date -u +%H:%M:%S)] ${*}"
}

## ---------- BUILD (only if PATCHED_TOR is not already built) ----------
if [ ! -x "${patched_tor}" ]; then
  log "configure (quiet, docs/tests/seccomp off)..."
  ./configure --disable-asciidoc --disable-manpage --disable-html-manual \
    --disable-unittests --disable-gcc-hardening --disable-seccomp \
    --disable-dependency-tracking >configure.out 2>&1 \
    || { log "configure FAILED"; tail -40 configure.out; exit 1; }
  log "make (the long part)..."
  make -j"${nproc_count}" 2>&1 | tee make.out \
    || { log "make FAILED"; tail -80 make.out; exit 1; }
fi
log "patched tor: $("${patched_tor}" --version | head -1)"
log "stock tor:   $("${stock_tor}" --version | head -1)"

## ---------- SETUP ----------
work="${root}/reprowork"
## style-ok: R-120 - standalone repo; safe-rm is Kicksecure-only and absent on a stock Tor build host.
rm -rf "${work}"
mkdir -p "${work}/relay/data" "${work}/client/data"
chmod 700 "${work}/relay/data" "${work}/client/data"
relay_or=9777

## SAFETY: a fully local, NON-published evil relay. The containment knobs below are
## deliberate and must not be relaxed:
##   - ORPort is loopback-only (127.0.0.1): unreachable from outside this host.
##   - PublishServerDescriptor 0: never advertised to the real Tor directory, so no
##     real client can discover or dial it.
##   - ExitRelay 0: never carries exit traffic.
## The patched binary must NEVER be run as a published or exit relay; its only role
## is to present an attacker-chosen certificate to the local client started below.
cat > "${work}/relay/torrc" <<EOF
ORPort 127.0.0.1:${relay_or}
SocksPort 0
ControlPort 0
DataDirectory ${work}/relay/data
Nickname evilrelay
AssumeReachable 1
PublishServerDescriptor 0
ExitRelay 0
ContactInfo none
Log notice file ${work}/relay/log
EOF

## ---------- RELAY (patched, post-dated certs) ----------
log "starting evil relay (TOR_EVIL_POSTDATE_DAYS=${postdate_days})..."
TOR_EVIL_POSTDATE_DAYS="${postdate_days}" "${patched_tor}" -f "${work}/relay/torrc" >"${work}/relay/stdout" 2>&1 &
relay_pid="${!}"
client_pid=""
cleanup() {
  kill "${relay_pid}" 2>/dev/null || true
  if [ -n "${client_pid}" ]; then
    kill "${client_pid}" 2>/dev/null || true
  fi
}
trap cleanup EXIT

## wait for the relay to generate its identity + open the ORPort
for _i in $(seq 1 30); do
  if [ -s "${work}/relay/data/fingerprint" ]; then
    break
  fi
  sleep 1
done
if [ ! -s "${work}/relay/data/fingerprint" ]; then
  log "relay did not create a fingerprint; relay log tail:"
  tail -30 "${work}/relay/log" "${work}/relay/stdout" 2>/dev/null || true
  exit 1
fi
fpr="$(awk '{print $2}' "${work}/relay/data/fingerprint")"
log "relay fingerprint: ${fpr}"
sleep 3

## ---------- CLIENT (stock tor, dials relay as a bridge) ----------
cat > "${work}/client/torrc" <<EOF
UseBridges 1
Bridge 127.0.0.1:${relay_or} ${fpr}
SocksPort 0
ControlPort 0
DataDirectory ${work}/client/data
ClientOnly 1
Log notice file ${work}/client/notice.log
Log info file ${work}/client/info.log
EOF

log "starting stock client (dials the evil bridge; notice+info sinks)..."
"${stock_tor}" -f "${work}/client/torrc" >"${work}/client/stdout" 2>&1 &
client_pid="${!}"

## let the client dial the bridge a few times
for _i in $(seq 1 40); do
  if grep --quiet "certificate lifetime runs from" "${work}/client/info.log" 2>/dev/null; then
    break
  fi
  sleep 1
done
sleep 2

## ---------- PRECONDITION ASSERTION ----------
## The rest is only meaningful if the evil relay actually produced an attacker
## lifetime line. An under-dated cert (POSTDATE_DAYS within Tor's 30-day future
## tolerance) or an unpatched / stale PATCHED_TOR yields NO line, in which case a
## "the notice sink dropped it" conclusion would be vacuously, misleadingly true.
## Fail loudly instead of reporting a false success.
if ! grep --quiet -e "certificate lifetime runs from" -- "${work}/client/info.log"; then
  log "FATAL: no 'certificate lifetime runs from' line in the client info log."
  log "Cause: PATCHED_TOR unpatched/stale, or POSTDATE_DAYS=${postdate_days} within Tor's 30-day future tolerance."
  log "info log tail:"
  tail -40 -- "${work}/client/info.log" 2>/dev/null || true
  exit 1
fi

## ---------- EVIDENCE ----------
printf '%s\n' "" "================ EVIDENCE ================"
printf '%s\n' "--- client INFO log: cert-lifetime + rejection + severity lines ---"
grep -nE "certificate lifetime runs from|Certificate (not yet valid|already expired)|bad CERTS cell" -- "${work}/client/info.log" \
  || printf '%s\n' "(none in info log)"

printf '%s\n' "" "--- same lines in the NOTICE log (shipped /run/tor/log level) ---"
grep -nE "certificate lifetime runs from|Certificate (not yet valid|already expired)|bad CERTS cell" -- "${work}/client/notice.log" \
  || printf '%s\n' "(NONE in notice log -- shipped sink drops the [info] line)"

printf '%s\n' "" "--- faithful helper sink on the INFO log (grep for invalid, sed the date) ---"
if grep -e "Certificate \(not yet valid\|already expired\)\." -- "${work}/client/info.log" >/dev/null; then
  printf '%s\n' "cert-lifetime-valid: INVALID (exit 1) -> a parser proceeds to the cert date"
else
  printf '%s\n' "cert-lifetime-valid: no match"
fi
extract_info="$(sed -n 's/^.*certificate lifetime runs from \(.*\) through.*$/\1/p' -- "${work}/client/info.log" | tail -n 1)"
printf '%s\n' "cert-valid-after (from INFO log): \"${extract_info}\""
if [ -n "${extract_info}" ]; then
  parsed_info="$(date --utc --date="${extract_info}" '+%F %T' 2>/dev/null || printf '%s\n' PARSE_FAIL)"
  now="$(date --utc '+%F %T')"
  printf '%s\n' "  => date -> ${parsed_info} UTC (real now: ${now} UTC)"
fi

printf '%s\n' "" "--- faithful helper sink on the NOTICE log (shipped config) ---"
extract_notice="$(sed -n 's/^.*certificate lifetime runs from \(.*\) through.*$/\1/p' -- "${work}/client/notice.log" | tail -n 1)"
printf '%s\n' "cert-valid-after (from NOTICE log): \"${extract_notice}\""
if [ -z "${extract_notice}" ]; then
  printf '%s\n' "  => EMPTY: the shipped notice sink defeats the relay/bridge path"
fi

printf '%s\n' "" "================ END EVIDENCE ================"
printf '%s\n' "REPRO_DONE"
