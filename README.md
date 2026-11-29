# c-tor-log-safety-research

Security research into a concrete footgun: a malicious Tor relay or bridge can
present a self-made link certificate with any `notBefore` date it likes, and Tor
logs that attacker-chosen date **verbatim** in a human-readable log line -- before
rejecting the connection. Any tool that parses the Tor log for a certificate
lifetime therefore reads an attacker-controlled date.

The concrete downstream consumer studied here is `anondate`, the best-effort
pre-sdwdate clock-bootstrap helper in Kicksecure / Whonix, which parsed that log
line to guess the current time when no Tor consensus was cached yet. The research
concludes that trusting the Tor log for a certificate lifetime is unsound, and the
consumer has since been changed to stop doing it (see "Status" below).

This repository documents the investigation, the live reproduction, and the
conclusion. It is published by the Kicksecure / Whonix project as security
research. Tor itself is not the vulnerable component: Tor correctly rejects the
forged certificate. The issue is a downstream tool trusting a log line that an
on-path or peer attacker can influence.

## The question

Can a malicious Tor **relay or bridge** -- not only an on-path MITM of a
directory-**authority** connection -- inject attacker-controlled bytes into the Tor
log lines that a helper parses? And if so, should the helper stop trusting the Tor
log for certificate lifetime entirely, rather than keep bolting on partial
cross-checks?

## Attack model

- Tor itself is trusted and uncompromised. The attacker forges nothing Tor-signed
  (no consensus, no descriptor, no authority signature).
- The attacker operates a relay/bridge the client dials, or sits on-path for a
  directory-authority dial, and presents a self-made TLS/link certificate whose
  `notBefore` is any date it chooses (up to year 9999).
- Tor validates the certificate and rejects the connection on identity pinning, but
  it logs the peer certificate lifetime **before** rejecting:

      Certificate not yet valid. Either their clock is set wrong, or your clock is wrong.
      (certificate lifetime runs from <attacker notBefore> through <...>. Your time is <now>.)

- A helper that greps/seds that line adopts `<attacker notBefore>` as a time hint
  and can move the system clock toward it.

## Findings (what is tested vs derived)

| Claim | Basis |
| --- | --- |
| The parsed date is the peer certificate `notBefore`, logged verbatim; attacker-controlled. | Source (`src/lib/tls/x509_openssl.c`) + **live repro (tested)**. |
| A relay/bridge dial logs the line at severity `INFO`. | **Live repro (tested)**: a stock client dialing a patched evil bridge logged it at `[info]`. |
| The shipped Whonix sink `Log notice file /run/tor/log` **drops** the `INFO` line. | **Live repro (tested)**: the same line was present in an `info` sink and absent from a `notice` sink. |
| A faithful copy of the helper's grep/sed extracts the attacker's future date from the `info` log and nothing from the `notice` log. | **Live repro (tested)**. |
| A directory-**authority** dial logs the line at severity `WARN`, which *does* land in the shipped `notice` sink and reach the helper. | **Source-derived (not live-reproduced)**: `src/core/or/channeltls.c` severity logic + `src/app/config/config.c` `LOG_PROTOCOL_WARN` default. |

### Reachability under the shipped configuration

- The shipped Whonix torrc sets exactly one sink: `Log notice file /run/tor/log`.
  The helper reads that sink.
- A **relay/bridge** dial logs the certificate line at `INFO`, so under the shipped
  config it never reaches the helper. That path is **latent**: it reaches the helper
  only if the operator enables a non-default `Log info`. (This corrects the original
  framing of the question, which assumed the relay/bridge path was reachable as
  shipped.)
- The **reachable** production vector is the directory-authority on-path MITM, which
  logs at `WARN` and does land in the shipped sink. That is source-derived here, not
  live-reproduced.

So the honest statement is: the **log-injection mechanism is proven and tested**
(a peer can put an attacker-chosen date into the Tor log); its reachability to the
helper under the shipped config is via the authority-`WARN` path (derived), while
the relay/bridge-`INFO` path is latent behind a non-default debug setting.

## Why a partial cross-check is not enough

A clock-bootstrap helper that rests on an attacker-chosen date cannot be rescued by
cross-checking it against another source:

- A far-future `notBefore` is not merely a wrong hint; adopting it is a sticky
  denial of service. Once the clock jumps forward, Tor sees every fresh consensus as
  expired, cannot bootstrap, and the time daemon (sdwdate) cannot run -- so the wrong
  clock persists after the attacker leaves, until a manual fix.
- A forward-only + build-date-floor policy (the safe parts of the helper) does not
  stop this, because the attack *is* a forward jump.
- A cross-check that compares the cert date against the consensus consumes the same
  poisonable date, and under the attack it can be made to false-reject an honest
  consensus and then fall back to the attacker's date -- strictly worse.

The sound fix is to stop deriving a clock from the Tor log at all. The authenticated
coverage that remains -- Tor consensus middle-range, the build-date minimum floor,
and sdwdate's precise correction once a circuit is up -- does not depend on any
attacker-influenceable bytes.

### Was a secure certificate-time source possible instead?

Investigated and ruled out (verified against Tor 0.4.9.15 source):

- Tor's ControlPort exposes no peer/link certificate dates (no `GETINFO` item; the
  relevant feature request was never implemented). The log is the only surface, and
  it carries no accept/reject marker.
- Authority key certificates *do* carry unforgeable, clock-independently validated
  dates, but Tor fetches them only to verify a consensus it already holds, so they
  are absent in the no-consensus cold-boot case and redundant whenever present; their
  bound is multi-month anyway (no better than the build-date floor).
- The TLS certificate lifetime check is clock-circular (it compares against the very
  clock being set).

No authenticated replacement exists, so the drop is final rather than deferred.

## Reproduction

See [`scripts/`](scripts/). The reproduction builds a patched Tor whose only change
is an environment-gated post-dating of every generated certificate's `notBefore`
(it reuses Tor's real certificate machinery; see
[`scripts/evil-relay-postdate.patch`](scripts/evil-relay-postdate.patch)), runs it
as an evil bridge, dials it with a stock Tor client logging to both an `info` and a
`notice` sink, and shows the attacker date landing in the `info` log, being dropped
by the `notice` sink, and being extracted by a faithful copy of the helper's parser.

- [`scripts/repro.sh`](scripts/repro.sh) -- the full live end-to-end reproduction.
- [`scripts/anondate-log-sink-demo.sh`](scripts/anondate-log-sink-demo.sh) -- a
  standalone, no-build demonstration of the parser against a crafted log line
  ([`scripts/fake_tor_log`](scripts/fake_tor_log)).
- [`evidence/repro-output.txt`](evidence/repro-output.txt) -- captured output of a
  real run.

Full write-up: [`FINDINGS.md`](FINDINGS.md).

## Status

The `anondate` consumer has been changed to stop parsing the Tor log for a
certificate lifetime: the `--tor-cert-lifetime-valid` / `--tor-cert-valid-after`
parsing and the consensus cross-check that depended on it were removed, leaving the
consensus middle-range + build-date floor + sdwdate as the only time sources.
Regression canaries lock the behavior (the helper must never emit a Tor-log cert
date). The change is in the project's Kicksecure `helper-scripts` (the `anondate` /
`anondate-get` scripts) and its `dist-ai` test suite.

## Scope and honesty note

Every claim above is labeled tested (live reproduction) or source-derived. The
log-injection mechanism is tested. The authority-`WARN` reachability path is
derived from Tor source, not live-reproduced. The relay/bridge path is latent under
the shipped configuration. Nothing here is a Tor vulnerability: Tor rejects the
forged certificate correctly; the finding is about a downstream consumer trusting
the log.

## Licensing

The Tor source fragment in `scripts/evil-relay-postdate.patch` derives from Tor
(`src/lib/tls/x509.c`), which is licensed under the 3-clause BSD license; that
fragment remains under Tor's license. The research text and the helper scripts in
this repository are published by the Kicksecure / Whonix project.
