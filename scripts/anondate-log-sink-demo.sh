#!/bin/bash
## Standalone, no-build demonstration of the log-parsing step.
##
## Feeds a Tor log (default: the bundled fake_tor_log, which contains an attacker
## far-future certificate line) to a faithful copy of the helper's parser and
## shows the attacker-chosen date being extracted. This isolates the parsing bug
## without building Tor or running a relay; repro.sh is the full live chain.
##
## Usage: anondate-log-sink-demo.sh [tor-log-file]
set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

here="$(cd -- "$(dirname -- "${0}")" && pwd)"
log_file="${1:-${here}/fake_tor_log}"

if [ ! -r "${log_file}" ]; then
  printf '%s\n' "FATAL: cannot read log file: ${log_file}" >&2
  exit 1
fi

printf '%s\n' "=== input log ==="
cat -- "${log_file}"

printf '%s\n' "" "=== step 1: cert-lifetime-valid (grep for the invalid marker) ==="
if grep -e "Certificate \(not yet valid\|already expired\)\." -- "${log_file}" >/dev/null; then
  printf '%s\n' "INVALID marker present -> a parser proceeds to read the cert date."
else
  printf '%s\n' "no invalid marker -> parser would not proceed."
fi

printf '%s\n' "" "=== step 2: cert-valid-after (sed the date out of the lifetime line) ==="
extracted="$(sed -n 's/^.*certificate lifetime runs from \(.*\) through.*$/\1/p' -- "${log_file}" | tail -n 1)"
printf '%s\n' "extracted notBefore: \"${extracted}\""

if [ -n "${extracted}" ]; then
  parsed="$(date --utc --date="${extracted}" '+%F %T' 2>/dev/null || printf '%s\n' PARSE_FAIL)"
  now="$(date --utc '+%F %T')"
  printf '%s\n' "parsed as a clock hint: ${parsed} UTC"
  printf '%s\n' "real now:              ${now} UTC"
  printf '%s\n' "" "A helper that trusts this moves the clock toward the attacker date."
else
  printf '%s\n' "" "no date extracted (e.g. a notice-level log where the [info] line is absent)."
fi
